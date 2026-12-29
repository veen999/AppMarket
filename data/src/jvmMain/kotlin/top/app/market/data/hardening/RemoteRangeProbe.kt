package top.app.market.data.hardening

import top.app.market.domain.hardening.ApkEntry
import top.app.market.domain.hardening.ApkProbe
import top.app.market.domain.hardening.AxmlParser
import top.app.market.domain.hardening.DexInfo
import top.app.market.domain.hardening.DexParser
import top.app.market.domain.hardening.HardeningDetector
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.hardening.HardeningVerdict
import top.app.market.domain.model.download.DownloadMeta
import top.app.market.domain.model.download.DownloadPart
import io.ktor.client.HttpClient
import io.ktor.client.request.header
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsChannel
import io.ktor.client.statement.request
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLProtocol
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.CancellationException
import java.io.ByteArrayOutputStream

/**
 * 远程 Range 探针：尾 64KB → EOCD → 中央目录 → 候选条目头验 ELF，
 * 全程只取区间字节，绝不下整包。
 *
 * - 仅 https；headers 原样带（过滤 Host/ContentLength/Range，加 Accept-Encoding: identity，
 *   与 ArtifactSourceReader 先例一致）；
 * - 必须 206 且 Content-Range 对齐，200（拒 Range）立即中止不读 body，整单 UNKNOWN；
 * - base part 选法照小米 primaryDownloadPart；增量只用完整包 URL（part.url），不用 patch；
 * - dex ≤2MB 全取解析，超过只取头报大小。
 */
internal class RemoteRangeHardeningScanner(
    private val httpClient: HttpClient,
    /** 仅单测本地 HttpServer 用；生产恒 false（只许 https）。 */
    private val allowInsecureHttpForTest: Boolean = false,
) : HardeningRemoteScanner {

    override suspend fun scan(meta: DownloadMeta): RemoteHardeningScan {
        val base = primaryPart(meta.parts)
        val (baseProbe, fileSize) = probePart(meta, base, isBase = true)
        // 分包应用（如 Google Play）的 lib/*.so 在 config split 里，只扫 base 会漏检误报未加固：
        // base + split 条目合并成一个探针再判定（dex/manifest 仍以 base 为准）。
        val splitParts = meta.parts
            .filter { it !== base && it.url.isNotBlank() && it.url != base.url }
            .distinctBy { it.url }
            .take(MAX_SPLIT_PARTS)
        if (splitParts.isEmpty()) {
            return RemoteHardeningScan(HardeningDetector.detect(baseProbe), fileSize)
        }
        val splitProbes = mutableListOf<RemoteApkProbe>()
        val splitFailures = mutableListOf<String>()
        for (part in splitParts) {
            runCatching { probePart(meta, part, isBase = false).first }
                .onSuccess { splitProbes += it }
                .onFailure { error ->
                    if (error is CancellationException) throw error
                    splitFailures += "split-scan-failed:${part.name.ifBlank { part.type }}"
                }
        }
        val verdict = HardeningDetector.detect(MergedApkProbe(baseProbe, splitProbes))
        val adjusted = when {
            splitFailures.isEmpty() -> verdict
            // split 没扫全时不能凭 base 就断言未加固；已命中加固的结论不受影响
            verdict.status == HardeningStatus.NONE_DETECTED -> HardeningVerdict(
                status = HardeningStatus.UNKNOWN,
                evidence = verdict.evidence + splitFailures,
                fakeCheckDone = verdict.fakeCheckDone,
            )
            else -> verdict.copy(evidence = verdict.evidence + splitFailures)
        }
        return RemoteHardeningScan(adjusted, fileSize)
    }

    /** 单个 part 的探针：尾部定长 → 中央目录 → 预取 manifest/dex（split 只取条目清单）。 */
    private suspend fun probePart(
        meta: DownloadMeta,
        part: DownloadPart,
        isBase: Boolean,
    ): Pair<RemoteApkProbe, Long> {
        val url = part.url.ifBlank { if (isBase) meta.url else "" }
        if (!url.startsWith("https://", ignoreCase = true) &&
            !(allowInsecureHttpForTest && url.startsWith("http://", ignoreCase = true))
        ) {
            throw HardeningScanException(
                HardeningFailureKind.RANGE_REJECTED,
                "仅支持 https 包地址",
            )
        }
        // meta.size 是全部分包总大小，只在单包时才能当 base 大小用
        val knownSize = part.size.takeIf { it > 0L }
            ?: if (isBase && meta.parts.size <= 1) meta.size.takeIf { it > 0L } ?: 0L else 0L
        val fetcher = RangeFetcher(httpClient, url, meta.requestHeaders, knownSize, allowInsecureHttpForTest)
        val fileSize = fetcher.resolveFileSize()
        val entries = CentralDirectoryReader.readEntries(fileSize) { offset, length ->
            fetcher.fetch(offset, length)
        } ?: throw HardeningScanException(
            HardeningFailureKind.PARSE,
            "中央目录解析失败（非 ZIP 或注释过长）",
        )
        val probe = RemoteApkProbe(fetcher, entries, meta.packageName)
        if (isBase) probe.prepare()
        return probe to fileSize
    }

    companion object {
        /** base part 选法照小米 primaryDownloadPart：name+type 都是 base → type base → 第一个。 */
        /** 最多合并扫描的 split 数（防异常多分包把扫描拖爆）。 */
        const val MAX_SPLIT_PARTS = 8

        fun primaryPart(parts: List<DownloadPart>): DownloadPart =
            parts.firstOrNull { it.name == "base" && it.type == "base" }
                ?: parts.firstOrNull { it.type == "base" }
                ?: parts.firstOrNull()
                ?: DownloadPart("", "base", "", 0L)
    }
}

/** 单个远程文件的 Range 取字节器；校验 206/Content-Range，封顶读取。 */
internal class RangeFetcher(
    private val httpClient: HttpClient,
    private val url: String,
    private val requestHeaders: Map<String, String>,
    knownSize: Long,
    private val allowInsecureHttpForTest: Boolean = false,
) {
    var fileSize: Long = knownSize
        private set

    private var tailCache: Pair<Long, ByteArray>? = null

    /** 定总长：已知大小直接用；未知则后缀 Range 取尾部，顺带缓存尾字节。 */
    suspend fun resolveFileSize(): Long {
        if (fileSize > 0L) return fileSize
        val tail = fetchRange(rangeHeader = "bytes=-${CentralDirectoryReader.TAIL_BYTES}")
        val total = tail.totalSize
            ?: throw HardeningScanException(
                HardeningFailureKind.RANGE_REJECTED,
                "响应缺少 Content-Range 总长",
            )
        fileSize = total
        tailCache = tail.start to tail.bytes
        return total
    }

    /** 取 [offset, offset+length) 字节（越界截断到文件尾）。 */
    suspend fun fetch(offset: Long, length: Int): ByteArray {
        if (length <= 0 || offset < 0) return ByteArray(0)
        val size = resolveFileSize()
        if (offset >= size) return ByteArray(0)
        val end = minOf(offset + length, size)
        tailCache?.let { (tailStart, tailBytes) ->
            if (offset >= tailStart && end <= tailStart + tailBytes.size) {
                return tailBytes.copyOfRange(
                    (offset - tailStart).toInt(),
                    (end - tailStart).toInt(),
                )
            }
        }
        val result = fetchRange(rangeHeader = "bytes=$offset-${end - 1}")
        if (result.start != offset) {
            throw HardeningScanException(
                HardeningFailureKind.RANGE_REJECTED,
                "Content-Range 起点不符：期望 $offset 实际 ${result.start}",
            )
        }
        return result.bytes
    }

    private data class RangeResult(val start: Long, val totalSize: Long?, val bytes: ByteArray)

    private suspend fun fetchRange(rangeHeader: String): RangeResult {
        try {
            return httpClient.prepareGet(url) {
                requestHeaders.forEach { (name, value) ->
                    if (!name.equals(HttpHeaders.Host, ignoreCase = true) &&
                        !name.equals(HttpHeaders.ContentLength, ignoreCase = true) &&
                        !name.equals(HttpHeaders.Range, ignoreCase = true)
                    ) {
                        header(name, value)
                    }
                }
                header(HttpHeaders.AcceptEncoding, "identity")
                header(HttpHeaders.Range, rangeHeader)
            }.execute { response ->
                when {
                    response.status == HttpStatusCode.TooManyRequests ||
                        response.status == HttpStatusCode.Forbidden ->
                        throw HardeningScanException(
                            HardeningFailureKind.RATE_LIMITED,
                            "源站限流 HTTP ${response.status.value}",
                        )
                    response.status == HttpStatusCode.OK ->
                        // 拒 Range 返回整包：不读 body 立即中止，绝不下整包
                        throw HardeningScanException(
                            HardeningFailureKind.RANGE_REJECTED,
                            "源站忽略 Range 返回 200",
                        )
                    response.status != HttpStatusCode.PartialContent ->
                        throw HardeningScanException(
                            HardeningFailureKind.RANGE_REJECTED,
                            "Range 请求失败 HTTP ${response.status.value}",
                        )
                }
                if (response.request.url.protocol != URLProtocol.HTTPS &&
                    !(allowInsecureHttpForTest && response.request.url.protocol == URLProtocol.HTTP)
                ) {
                    throw HardeningScanException(
                        HardeningFailureKind.RANGE_REJECTED,
                        "重定向离开 https",
                    )
                }
                val contentRange = response.headers[HttpHeaders.ContentRange]
                val parsed = parseContentRange(contentRange)
                    ?: throw HardeningScanException(
                        HardeningFailureKind.RANGE_REJECTED,
                        "206 缺少合法 Content-Range",
                    )
                val expectedLength = (parsed.end - parsed.start + 1).coerceAtLeast(0)
                if (expectedLength > MAX_RANGE_BYTES) {
                    throw HardeningScanException(
                        HardeningFailureKind.PARSE,
                        "Range 响应过大：$expectedLength",
                    )
                }
                // 只读声明区间字节数，多一字节都不收
                val bytes = readCapped(response.bodyAsChannel(), expectedLength.toInt())
                RangeResult(parsed.start, parsed.total, bytes)
            }
        } catch (error: HardeningScanException) {
            throw error
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            throw HardeningScanException(
                HardeningFailureKind.NETWORK,
                error.message ?: "Range 请求网络失败",
                error,
            )
        }
    }

    private suspend fun readCapped(
        channel: io.ktor.utils.io.ByteReadChannel,
        maxBytes: Int,
    ): ByteArray {
        val output = ByteArrayOutputStream(minOf(maxBytes, 64 * 1024))
        val buffer = ByteArray(32 * 1024)
        var remaining = maxBytes
        while (remaining > 0) {
            val read = channel.readAvailable(buffer, 0, minOf(buffer.size, remaining))
            if (read < 0) break
            if (read == 0) continue
            output.write(buffer, 0, read)
            remaining -= read
        }
        return output.toByteArray()
    }

    private data class ContentRange(val start: Long, val end: Long, val total: Long?)

    private fun parseContentRange(raw: String?): ContentRange? {
        // bytes start-end/total（total 可为 *）
        val match = CONTENT_RANGE_REGEX.matchEntire(raw?.trim() ?: return null) ?: return null
        val start = match.groupValues[1].toLongOrNull() ?: return null
        val end = match.groupValues[2].toLongOrNull() ?: return null
        val total = match.groupValues[3].toLongOrNull()
        if (end < start) return null
        return ContentRange(start, end, total)
    }

    private companion object {
        const val MAX_RANGE_BYTES = 64L * 1024 * 1024
        val CONTENT_RANGE_REGEX = Regex("""bytes\s+(\d+)-(\d+)/(\d+|\*)""", RegexOption.IGNORE_CASE)
    }
}

/** 远程探针的 ApkProbe 视图：manifest/dex 在 prepare() 预取，条目头按需 Range 取。 */
internal class RemoteApkProbe(
    private val fetcher: RangeFetcher,
    override val entries: List<ApkEntry>,
    private val fallbackPackageName: String,
) : ApkProbe {

    private val entryByName: Map<String, ApkEntry> = entries.associateBy { it.name }
    private val headCache = mutableMapOf<String, ByteArray?>()

    private var manifestInfo = AxmlParser.ManifestInfo()
    private var preparedDexInfo: DexInfo? = null

    override val packageName: String?
        get() = manifestInfo.packageName ?: fallbackPackageName.takeIf { it.isNotBlank() }
    override val applicationClass: String? get() = manifestInfo.applicationClass
    override val dexInfo: DexInfo? get() = preparedDexInfo

    /** 预取 manifest 与 dex（失败降级：动态/类名规则跳过，只靠文件名表）。 */
    suspend fun prepare() {
        runCatching {
            entryBytes("AndroidManifest.xml", MAX_MANIFEST_BYTES)
                ?.takeIf { bytes ->
                    val entrySize = entryByName["AndroidManifest.xml"]?.size ?: -1L
                    entrySize < 0 || bytes.size.toLong() >= entrySize
                }
                ?.let { manifestInfo = AxmlParser.parse(it) }
        }
        val dex = entryByName["classes.dex"] ?: return
        preparedDexInfo = when {
            dex.size < 0 -> null
            dex.size > MAX_REMOTE_DEX_BYTES -> {
                // 只取 dex 头确认魔数，类清单不取（伪检标未完成）
                runCatching { entryBytes("classes.dex", DEX_HEAD_BYTES) }
                // 只取 dex 头：activityCheckComplete=false，伪检不判伪
                DexInfo(size = dex.size, activityCheckComplete = false)
            }
            else -> runCatching { entryBytes("classes.dex", MAX_REMOTE_DEX_BYTES.toInt()) }
                .getOrNull()
                ?.takeIf { it.size.toLong() >= dex.size }
                ?.let { DexParser.parse(it, dex.size) }
                ?: DexInfo(size = dex.size, activityCheckComplete = false)
        }
    }

    override suspend fun entryHead(name: String, maxBytes: Int): ByteArray? {
        if (headCache.containsKey(name)) {
            return headCache[name]?.copyOf(minOf(headCache[name]!!.size, maxBytes))
        }
        val fetched = runCatching { entryBytes(name, maxBytes) }.getOrNull()
        // 探针语义：取不到/取不全返回 null（引擎判 UNKNOWN 不冒充未检测到）；
        // 真取到字节但非 ELF/不足 4 字节是已验证排除，原样返回
        val entrySize = entryByName[name]?.size ?: -1L
        val bytes = if (fetched != null && entrySize >= maxBytes && fetched.size < maxBytes) {
            null
        } else {
            fetched
        }
        headCache[name] = bytes
        return bytes
    }

    /**
     * 取条目解压后前 [maxBytes] 字节：本地头 + 数据尽量一次 Range 取回
     * （头后预留 name/extra 余量），不够再补取。
     */
    private suspend fun entryBytes(name: String, maxBytes: Int): ByteArray? {
        val entry = entryByName[name] ?: return null
        if (entry.localHeaderOffset < 0) return null
        val compressedWanted = when (entry.method) {
            ZipEntryInflate.METHOD_STORED -> minOf(maxBytes.toLong(), entry.size.coerceAtLeast(0))
            ZipEntryInflate.METHOD_DEFLATED -> minOf(
                entry.compressedSize.coerceAtLeast(0),
                maxOf(64L * 1024, maxBytes.toLong() * 2),
            )
            else -> return null
        }
        // 一次取本地头 + 1024 余量（name/extra）+ 压缩数据
        val windowLength = (30 + LOCAL_HEADER_SLACK + compressedWanted)
            .coerceAtMost(MAX_ENTRY_WINDOW_BYTES)
            .toInt()
        val window = fetcher.fetch(entry.localHeaderOffset, windowLength)
        val dataOffset = top.app.market.domain.hardening.ZipCentralDirectory
            .entryDataOffset(window, entry.localHeaderOffset)
        if (dataOffset < 0) return null
        val dataStartInWindow = (dataOffset - entry.localHeaderOffset).toInt()
        val compressed = if (dataStartInWindow in 0..window.size &&
            window.size - dataStartInWindow >= compressedWanted
        ) {
            window.copyOfRange(dataStartInWindow, dataStartInWindow + compressedWanted.toInt())
        } else {
            // 本地头 name/extra 超出余量或数据没取全，单独补取数据区间
            fetcher.fetch(dataOffset, compressedWanted.toInt())
        }
        return ZipEntryInflate.inflateHead(compressed, entry.method, maxBytes)
    }

    companion object {
        const val MAX_REMOTE_DEX_BYTES = 2L * 1024 * 1024
        const val MAX_MANIFEST_BYTES = 1024 * 1024
        const val DEX_HEAD_BYTES = 112
        const val LOCAL_HEADER_SLACK = 1024L
        const val MAX_ENTRY_WINDOW_BYTES = 8L * 1024 * 1024
    }
}

/** base + split 合并探针：条目合并，entryHead 路由到条目所属 part，manifest/dex 以 base 为准。 */
internal class MergedApkProbe(
    private val base: RemoteApkProbe,
    private val splits: List<RemoteApkProbe>,
) : ApkProbe {
    override val entries: List<ApkEntry> = base.entries + splits.flatMap { it.entries }
    override val packageName: String? get() = base.packageName
    override val applicationClass: String? get() = base.applicationClass
    override val dexInfo: DexInfo? get() = base.dexInfo

    override suspend fun entryHead(name: String, maxBytes: Int): ByteArray? {
        if (base.entries.any { it.name == name }) return base.entryHead(name, maxBytes)
        for (split in splits) {
            if (split.entries.any { it.name == name }) return split.entryHead(name, maxBytes)
        }
        return null
    }
}
