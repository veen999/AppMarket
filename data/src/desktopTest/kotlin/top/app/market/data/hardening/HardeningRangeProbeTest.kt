package top.app.market.data.hardening

import top.app.market.domain.hardening.HardeningDetector
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.model.download.DownloadMeta
import top.app.market.domain.model.download.DownloadPart
import top.app.market.domain.model.market.AppSource
import com.sun.net.httpserver.HttpServer
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Range 探针单测：本地 HttpServer 验证 206 正常 / 200 拒绝不下整包 / ZIP64 / 探针语义。 */
class HardeningRangeProbeTest {

    private var server: HttpServer? = null
    private var http: HttpClient? = null
    private val bytesWritten = AtomicLong(0)
    private val rangeHeaders = CopyOnWriteArrayList<String?>()
    private val seenHeaders = CopyOnWriteArrayList<Map<String, String>>()

    @AfterTest
    fun tearDown() {
        http?.close()
        server?.stop(0)
    }

    private fun startServer(apk: ByteArray, supportRange: Boolean): String {
        bytesWritten.set(0)
        rangeHeaders.clear()
        seenHeaders.clear()
        val created = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/app.apk") { exchange ->
                val range = exchange.requestHeaders.getFirst("Range")
                rangeHeaders.add(range)
                seenHeaders.add(
                    exchange.requestHeaders.entries.associate { it.key to it.value.joinToString(",") },
                )
                try {
                    if (!supportRange || range == null) {
                        exchange.sendResponseHeaders(200, apk.size.toLong())
                        exchange.responseBody.use { output ->
                            var offset = 0
                            while (offset < apk.size) {
                                val chunk = minOf(64 * 1024, apk.size - offset)
                                output.write(apk, offset, chunk)
                                output.flush()
                                bytesWritten.addAndGet(chunk.toLong())
                                offset += chunk
                            }
                        }
                    } else {
                        val (start, end) = parseRange(range, apk.size)
                        val body = apk.copyOfRange(start, end + 1)
                        exchange.responseHeaders.add(
                            "Content-Range",
                            "bytes $start-$end/${apk.size}",
                        )
                        exchange.sendResponseHeaders(206, body.size.toLong())
                        exchange.responseBody.use { output ->
                            output.write(body)
                            bytesWritten.addAndGet(body.size.toLong())
                        }
                    }
                } catch (_: Throwable) {
                    // 客户端中止（200 拒绝场景）时写失败属预期
                }
            }
            start()
        }
        server = created
        http = HttpClient(CIO)
        return "http://127.0.0.1:${created.address.port}/app.apk"
    }

    private fun parseRange(range: String, total: Int): Pair<Int, Int> {
        val spec = range.removePrefix("bytes=")
        return if (spec.startsWith("-")) {
            val suffix = spec.removePrefix("-").toInt()
            maxOf(0, total - suffix) to total - 1
        } else {
            val start = spec.substringBefore("-").toInt()
            val end = spec.substringAfter("-").toIntOrNull() ?: (total - 1)
            start to minOf(end, total - 1)
        }
    }

    private fun meta(url: String, size: Long, headers: Map<String, String> = emptyMap()) =
        DownloadMeta(
            appId = 1L,
            packageName = "com.example.app",
            displayName = "示例",
            versionName = "1.0",
            versionCode = 100L,
            url = url,
            size = size,
            parts = listOf(DownloadPart("base", "base", url, size)),
            requestHeaders = headers,
            source = AppSource.XIAOMI,
        )

    private fun scanner() = RemoteRangeHardeningScanner(http!!, allowInsecureHttpForTest = true)

    @Test
    fun range206DetectsVendorWithoutDownloadingWholeApk() = runBlocking {
        val apk = TestApkBuilder.protectedApk(
            extraEntries = listOf(
                TestApkBuilder.Entry("assets/pad.bin", ByteArray(2 * 1024 * 1024)),
            ),
        )
        val url = startServer(apk, supportRange = true)
        val result = scanner().scan(
            meta(url, apk.size.toLong(), headers = mapOf("X-Test-Token" to "abc")),
        )
        assertEquals(HardeningStatus.PROTECTED, result.verdict.status)
        assertEquals("360企业版", result.verdict.vendor)
        assertEquals(apk.size.toLong(), result.apkSize)
        // 只取尾部/中央目录/条目头，远小于整包
        assertTrue(bytesWritten.get() < apk.size / 4, "written=${bytesWritten.get()} apk=${apk.size}")
        assertTrue(rangeHeaders.all { it != null && it.startsWith("bytes=") })
        // headers 原样带
        assertTrue(seenHeaders.any { headers ->
            headers.entries.any { it.key.equals("X-Test-Token", true) && it.value == "abc" }
        })
    }

    @Test
    fun rangeRejected200AbortsWithoutDownloadingWholeApk() = runBlocking {
        val apk = TestApkBuilder.protectedApk(
            extraEntries = listOf(
                TestApkBuilder.Entry("assets/pad.bin", ByteArray(16 * 1024 * 1024)),
            ),
        )
        val url = startServer(apk, supportRange = false)
        val error = assertFailsWith<HardeningScanException> {
            scanner().scan(meta(url, apk.size.toLong()))
        }
        assertEquals(HardeningFailureKind.RANGE_REJECTED, error.kind)
        // 只发一次请求且没把整包读下来
        assertEquals(1, rangeHeaders.size)
        Thread.sleep(200)
        assertTrue(
            bytesWritten.get() < apk.size,
            "written=${bytesWritten.get()} apk=${apk.size}",
        )
    }

    @Test
    fun zip64CentralDirectoryParses() = runBlocking {
        val apk = TestApkBuilder.protectedApk(zip64 = true)
        val url = startServer(apk, supportRange = true)
        val result = scanner().scan(meta(url, apk.size.toLong()))
        assertEquals(HardeningStatus.PROTECTED, result.verdict.status)
        assertEquals("360企业版", result.verdict.vendor)
    }

    @Test
    fun unknownSizeUsesSuffixRange() = runBlocking {
        val apk = TestApkBuilder.protectedApk()
        val url = startServer(apk, supportRange = true)
        val result = scanner().scan(meta(url, size = 0L))
        assertEquals(HardeningStatus.PROTECTED, result.verdict.status)
        assertEquals(apk.size.toLong(), result.apkSize)
    }

    @Test
    fun deflatedDexParses() = runBlocking {
        val apk = TestApkBuilder.protectedApk(deflateDex = true)
        val url = startServer(apk, supportRange = true)
        val result = scanner().scan(meta(url, apk.size.toLong()))
        assertEquals(HardeningStatus.PROTECTED, result.verdict.status)
    }

    @Test
    fun nonElfCandidateIsVerifiedExclusion() = runBlocking {
        // 候选 .so 取到字节但非 ELF：已验证排除 → NONE_DETECTED，不是 UNKNOWN
        val apk = TestApkBuilder.protectedApk(soData = ByteArray(64) { 0x41 })
        val url = startServer(apk, supportRange = true)
        val result = scanner().scan(meta(url, apk.size.toLong()))
        assertEquals(HardeningStatus.NONE_DETECTED, result.verdict.status)
    }

    @Test
    fun largeDexHeadOnlyDoesNotJudgeFake() = runBlocking {
        // dex >2MB 只取头：activityCheckComplete=false，伪检不判 FAKE
        val apk = TestApkBuilder.protectedApk(
            dex = TestApkBuilder.dexBytes(size = 3 * 1024 * 1024, classDefsSize = 500),
        )
        val url = startServer(apk, supportRange = true)
        val result = scanner().scan(meta(url, apk.size.toLong()))
        assertEquals(HardeningStatus.PROTECTED, result.verdict.status)
        assertEquals(false, result.verdict.fakeCheckDone)
    }

    @Test
    fun localProbeDetectsAndUnreadableCandidateIsUnknown() = runBlocking {
        val apk = TestApkBuilder.protectedApk()
        val file = File.createTempFile("hardening-test", ".apk").apply {
            writeBytes(apk)
            deleteOnExit()
        }
        val verdict = LocalFileHardeningScanner().scanFile(file.absolutePath)
        assertEquals(HardeningStatus.PROTECTED, verdict?.status)
        assertEquals("360企业版", verdict?.vendor)

        // 候选 .so 数据读不到（entryHead 返回 null）→ UNKNOWN，不冒充未检测到
        val delegate = FileRandomAccessReader(file)
        val soEntryOffset = apk.indexOfSubsequence(TestApkBuilder.elfBytes(4))
        val brokenReader = object : RandomAccessReader {
            override val size: Long = delegate.size
            override fun readAt(offset: Long, length: Int): ByteArray =
                if (offset >= soEntryOffset && offset < soEntryOffset + 64) {
                    ByteArray(0)
                } else {
                    delegate.readAt(offset, length)
                }
        }
        val brokenVerdict = HardeningDetector.detect(LocalApkProbe(brokenReader))
        assertEquals(HardeningStatus.UNKNOWN, brokenVerdict.status)
        delegate.close()
    }


    @Test
    fun splitPartLibIsMergedIntoVerdict() = runBlocking {
        // GP 分包形态：base 只有 dex，特征 .so 在 config split 里，只扫 base 会漏检
        val base = TestApkBuilder.build(
            listOf(TestApkBuilder.Entry("classes.dex", TestApkBuilder.dexBytes())),
        )
        val split = TestApkBuilder.build(
            listOf(
                TestApkBuilder.Entry(
                    "lib/arm64-v8a/libjiagu_vip_a64.so",
                    TestApkBuilder.elfBytes(),
                ),
            ),
        )
        val files = mapOf("/base.apk" to base, "/split.apk" to split)
        val created = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            files.forEach { (path, apk) ->
                createContext(path) { exchange ->
                    val range = exchange.requestHeaders.getFirst("Range")!!
                    val (start, end) = parseRange(range, apk.size)
                    val body = apk.copyOfRange(start, end + 1)
                    exchange.responseHeaders.add("Content-Range", "bytes $start-$end/${apk.size}")
                    exchange.sendResponseHeaders(206, body.size.toLong())
                    exchange.responseBody.use { it.write(body) }
                }
            }
            start()
        }
        server = created
        http = HttpClient(CIO)
        val port = created.address.port
        val meta = DownloadMeta(
            appId = 0L,
            packageName = "com.example.app",
            displayName = "示例",
            versionName = "1.0",
            versionCode = 100L,
            url = "http://127.0.0.1:$port/base.apk",
            size = (base.size + split.size).toLong(),
            parts = listOf(
                DownloadPart("base", "base", "http://127.0.0.1:$port/base.apk", base.size.toLong()),
                DownloadPart(
                    "config.arm64_v8a", "split",
                    "http://127.0.0.1:$port/split.apk", split.size.toLong(),
                ),
            ),
            source = AppSource.GOOGLE_PLAY,
        )
        val result = scanner().scan(meta)
        assertEquals(HardeningStatus.PROTECTED, result.verdict.status)
        assertEquals("360企业版", result.verdict.vendor)
        assertEquals(base.size.toLong(), result.apkSize)
    }

    @Test
    fun splitFailureDoesNotClaimNoneDetected() = runBlocking {
        val base = TestApkBuilder.build(
            listOf(TestApkBuilder.Entry("classes.dex", TestApkBuilder.dexBytes())),
        )
        val url = startServer(base, supportRange = true)
        val meta = meta(url, base.size.toLong()).copy(
            parts = listOf(
                DownloadPart("base", "base", url, base.size.toLong()),
                // split 地址无效（非 https）：扫不全时结论必须是 UNKNOWN，不能报未加固
                DownloadPart("config.arm64_v8a", "split", "not-a-url", 100L),
            ),
        )
        val result = scanner().scan(meta)
        assertEquals(HardeningStatus.UNKNOWN, result.verdict.status)
        assertTrue(result.verdict.evidence.any { it.startsWith("split-scan-failed") })
    }

    private fun ByteArray.indexOfSubsequence(needle: ByteArray): Int {
        outer@ for (i in 0..size - needle.size) {
            for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }
}
