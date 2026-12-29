package top.app.market.data.hardening

import top.app.market.domain.hardening.ApkEntry
import top.app.market.domain.hardening.ApkProbe
import top.app.market.domain.hardening.AxmlParser
import top.app.market.domain.hardening.DexInfo
import top.app.market.domain.hardening.DexParser
import top.app.market.domain.hardening.HardeningDetector
import top.app.market.domain.hardening.HardeningVerdict
import top.app.market.domain.hardening.ZipCentralDirectory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.util.zip.Inflater

/** 随机读抽象：本地文件（RandomAccessFile）与 Android MediaStore fd（FileChannel）共用。 */
internal interface RandomAccessReader {
    val size: Long
    fun readAt(offset: Long, length: Int): ByteArray
}

internal class FileRandomAccessReader(file: File) : RandomAccessReader, AutoCloseable {
    private val raf = RandomAccessFile(file, "r")
    override val size: Long = raf.length()

    @Synchronized
    override fun readAt(offset: Long, length: Int): ByteArray {
        if (offset < 0 || offset >= size || length <= 0) return ByteArray(0)
        val wanted = minOf(length.toLong(), size - offset).toInt()
        val buffer = ByteArray(wanted)
        raf.seek(offset)
        raf.readFully(buffer)
        return buffer
    }

    override fun close() = raf.close()
}

internal class ChannelRandomAccessReader(private val channel: FileChannel) : RandomAccessReader {
    override val size: Long = channel.size()

    @Synchronized
    override fun readAt(offset: Long, length: Int): ByteArray {
        if (offset < 0 || offset >= size || length <= 0) return ByteArray(0)
        val wanted = minOf(length.toLong(), size - offset).toInt()
        val buffer = ByteBuffer.allocate(wanted)
        var position = offset
        while (buffer.hasRemaining()) {
            val read = channel.read(buffer, position)
            if (read < 0) break
            position += read
        }
        return buffer.array().copyOf(buffer.position())
    }
}

/** ZIP 条目解压辅助（stored 直取 / deflated Inflater，输出封顶）。 */
internal object ZipEntryInflate {
    const val METHOD_STORED = 0
    const val METHOD_DEFLATED = 8

    /** 把压缩字节解到最多 [maxBytes]；解压失败返回 null。 */
    fun inflateHead(compressed: ByteArray, method: Int, maxBytes: Int): ByteArray? =
        when (method) {
            METHOD_STORED -> compressed.copyOf(minOf(compressed.size, maxBytes))
            METHOD_DEFLATED -> {
                val inflater = Inflater(true)
                try {
                    inflater.setInput(compressed)
                    val out = ByteArray(maxBytes)
                    var produced = 0
                    while (produced < maxBytes && !inflater.finished()) {
                        val count = inflater.inflate(out, produced, maxBytes - produced)
                        if (count == 0) break // 需要更多输入，现有字节已解完
                        produced += count
                    }
                    out.copyOf(produced)
                } catch (_: Throwable) {
                    null
                } finally {
                    inflater.end()
                }
            }
            else -> null
        }
}

/**
 * 中央目录定位共用逻辑：给定「按区间取字节」函数，解析 EOCD（含 ZIP64）与中央目录。
 * 本地随机读与远程 Range 共用，取字节方式不同、解析一致。
 */
internal object CentralDirectoryReader {

    /** 尾部取样大小：EOCD 22 字节 + 最大注释 64KB。 */
    const val TAIL_BYTES = 64 * 1024 + 22
    const val MAX_CENTRAL_DIRECTORY_BYTES = 64L * 1024 * 1024

    suspend fun readEntries(
        fileSize: Long,
        fetch: suspend (offset: Long, length: Int) -> ByteArray,
    ): List<ApkEntry>? {
        if (fileSize < 22) return null
        val tailLength = minOf(fileSize, TAIL_BYTES.toLong()).toInt()
        val tail = fetch(fileSize - tailLength, tailLength)
        var end = ZipCentralDirectory.locateEnd(tail, fileSize) ?: return null
        if (with(ZipCentralDirectory) { end.needsZip64() }) {
            if (end.eocdOffset < 20) return null
            val locator = fetch(end.eocdOffset - 20, 20)
            val zip64Offset = ZipCentralDirectory.zip64EndOffset(locator)
            if (zip64Offset < 0) return null
            val zip64End = fetch(zip64Offset, 56)
            end = ZipCentralDirectory.parseZip64End(zip64End, end.eocdOffset) ?: return null
        }
        if (end.centralDirectorySize < 0 ||
            end.centralDirectorySize > MAX_CENTRAL_DIRECTORY_BYTES ||
            end.centralDirectoryOffset < 0 ||
            end.centralDirectoryOffset + end.centralDirectorySize > fileSize
        ) {
            return null
        }
        val cd = fetch(
            end.centralDirectoryOffset,
            end.centralDirectorySize.toInt(),
        )
        if (cd.size.toLong() < end.centralDirectorySize) return null
        return ZipCentralDirectory.parseEntries(cd)
    }
}

/**
 * 本地 APK 探针：RandomAccessFile/Channel 随机读中央目录、条目头、manifest、dex。
 * dex ≤32MB 全读解析，超过只报大小（伪检对 >20MB dex 本就免检）。
 */
internal class LocalApkProbe(
    private val reader: RandomAccessReader,
    entriesOverride: List<ApkEntry>? = null,
) : ApkProbe {

    override val entries: List<ApkEntry> = entriesOverride ?: readEntriesBlocking()

    private val entryByName: Map<String, ApkEntry> = entries.associateBy { it.name }

    private val manifestInfo: AxmlParser.ManifestInfo by lazy {
        entryBytesBlocking("AndroidManifest.xml", MAX_MANIFEST_BYTES)
            ?.takeIf { bytes ->
                val entrySize = entryByName["AndroidManifest.xml"]?.size ?: -1L
                entrySize < 0 || bytes.size.toLong() >= entrySize
            }
            ?.let { AxmlParser.parse(it) }
            ?: AxmlParser.ManifestInfo()
    }

    override val packageName: String? get() = manifestInfo.packageName
    override val applicationClass: String? get() = manifestInfo.applicationClass

    override val dexInfo: DexInfo? by lazy {
        val dex = entryByName["classes.dex"] ?: return@lazy null
        when {
            dex.size < 0 -> null
            // dex 没全取（超限/读失败）：activityCheckComplete=false，伪检不判伪
            dex.size > MAX_LOCAL_DEX_BYTES ->
                DexInfo(size = dex.size, activityCheckComplete = false)
            else -> entryBytesBlocking("classes.dex", MAX_LOCAL_DEX_BYTES.toInt())
                ?.takeIf { it.size.toLong() >= dex.size }
                ?.let { DexParser.parse(it, dex.size) }
                ?: DexInfo(size = dex.size, activityCheckComplete = false)
        }
    }

    override suspend fun entryHead(name: String, maxBytes: Int): ByteArray? =
        withContext(Dispatchers.IO) {
            val bytes = runCatching { entryBytesBlocking(name, maxBytes) }.getOrNull()
                ?: return@withContext null
            // 探针语义：取不到/取不全返回 null（引擎判 UNKNOWN 不冒充未检测到）；
            // 真读到字节但不足（如空文件/短文件）是已验证排除，原样返回
            val entrySize = entryByName[name]?.size ?: -1L
            if (entrySize >= maxBytes && bytes.size < maxBytes) null else bytes
        }

    private fun readEntriesBlocking(): List<ApkEntry> {
        // 构造期同步读：调用方在 IO 线程创建探针
        val fileSize = reader.size
        if (fileSize < 22) return emptyList()
        val tailLength = minOf(fileSize, CentralDirectoryReader.TAIL_BYTES.toLong()).toInt()
        val tail = reader.readAt(fileSize - tailLength, tailLength)
        var end = ZipCentralDirectory.locateEnd(tail, fileSize) ?: return emptyList()
        if (with(ZipCentralDirectory) { end.needsZip64() }) {
            if (end.eocdOffset < 20) return emptyList()
            val locator = reader.readAt(end.eocdOffset - 20, 20)
            val zip64Offset = ZipCentralDirectory.zip64EndOffset(locator)
            if (zip64Offset < 0) return emptyList()
            val zip64End = reader.readAt(zip64Offset, 56)
            end = ZipCentralDirectory.parseZip64End(zip64End, end.eocdOffset)
                ?: return emptyList()
        }
        if (end.centralDirectorySize < 0 ||
            end.centralDirectorySize > CentralDirectoryReader.MAX_CENTRAL_DIRECTORY_BYTES ||
            end.centralDirectoryOffset < 0 ||
            end.centralDirectoryOffset + end.centralDirectorySize > fileSize
        ) {
            return emptyList()
        }
        val cd = reader.readAt(end.centralDirectoryOffset, end.centralDirectorySize.toInt())
        return ZipCentralDirectory.parseEntries(cd)
    }

    /** 取条目解压后前 [maxBytes] 字节；stored 直读、deflated 流式解压封顶。 */
    private fun entryBytesBlocking(name: String, maxBytes: Int): ByteArray? {
        val entry = entryByName[name] ?: return null
        if (entry.localHeaderOffset < 0) return null
        val header = reader.readAt(entry.localHeaderOffset, 30)
        val dataOffset = ZipCentralDirectory.entryDataOffset(header, entry.localHeaderOffset)
        if (dataOffset < 0) return null
        return when (entry.method) {
            ZipEntryInflate.METHOD_STORED -> {
                val wanted = minOf(maxBytes.toLong(), entry.size.coerceAtLeast(0)).toInt()
                reader.readAt(dataOffset, wanted)
            }
            ZipEntryInflate.METHOD_DEFLATED -> inflateEntry(entry, dataOffset, maxBytes)
            else -> null
        }
    }

    private fun inflateEntry(entry: ApkEntry, dataOffset: Long, maxBytes: Int): ByteArray? {
        val inflater = Inflater(true)
        try {
            val out = ByteArray(maxBytes)
            var produced = 0
            var consumed = 0L
            val compressedTotal = entry.compressedSize.coerceAtLeast(0)
            while (produced < maxBytes && !inflater.finished()) {
                if (inflater.needsInput()) {
                    if (consumed >= compressedTotal) break
                    val chunkLength = minOf(64L * 1024, compressedTotal - consumed).toInt()
                    val chunk = reader.readAt(dataOffset + consumed, chunkLength)
                    if (chunk.isEmpty()) break
                    inflater.setInput(chunk)
                    consumed += chunk.size
                }
                val count = inflater.inflate(out, produced, maxBytes - produced)
                if (count == 0 && inflater.needsInput() && consumed >= compressedTotal) break
                produced += count
            }
            return out.copyOf(produced)
        } catch (_: Throwable) {
            return null
        } finally {
            inflater.end()
        }
    }

    companion object {
        const val MAX_LOCAL_DEX_BYTES = 32L * 1024 * 1024
        const val MAX_MANIFEST_BYTES = 4 * 1024 * 1024
    }
}

/** 本地文件扫描实现（已安装包 baseApkPath）。 */
internal class LocalFileHardeningScanner : HardeningLocalScanner {
    override suspend fun scanFile(path: String): HardeningVerdict? =
        withContext(Dispatchers.IO) {
            val file = File(path)
            if (!file.isFile || !file.canRead()) return@withContext null
            runCatching {
                FileRandomAccessReader(file).use { reader ->
                    val probe = LocalApkProbe(reader)
                    if (probe.entries.isEmpty()) null else HardeningDetector.detect(probe)
                }
            }.getOrNull()
        }
}
