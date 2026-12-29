package top.app.market.data.remote.googleplay

import io.ktor.client.HttpClient
import io.ktor.client.engine.ProxyBuilder
import io.ktor.client.engine.cio.CIO
import io.ktor.client.request.header
import io.ktor.client.request.prepareGet
import io.ktor.client.statement.bodyAsChannel
import io.ktor.http.HttpHeaders
import io.ktor.http.Url
import io.ktor.utils.io.readAvailable
import kotlinx.coroutines.runBlocking
import top.app.market.data.hardening.RemoteRangeHardeningScanner
import top.app.market.data.platform.installSharedHttp
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.MarketAppInfo
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Google Play 加固扫描/复制直链 live 探针（env 门控，默认跳过）：
 * downloadMeta → 无头 Range（复制直链形态）→ RemoteRangeHardeningScanner 全链路。
 * 只打印域名、query 键名、Cookie 名，不打印 token/cookie 值。
 * 注：本机代理拦 *.gvt1.com 且 play.googleapis.com 证书校验不过，需在能直连 Google 的网络跑。
 */
class LiveGooglePlayScanTest {
    @Test
    fun probesScanAndDirectLink() = runBlocking {
        if (System.getenv(ENABLE_ENV) != "1") return@runBlocking
        // 本机出网走环境代理（真机直连）：探针自建带代理的 client，生产代码不动
        val proxyUrl = System.getenv("https_proxy") ?: System.getenv("HTTPS_PROXY")
        val client = HttpClient(CIO) {
            installSharedHttp()
            if (!proxyUrl.isNullOrBlank()) {
                engine { proxy = ProxyBuilder.http(Url(proxyUrl)) }
            }
        }
        try {
            val config = GooglePlayConfig()
            val api = GooglePlayApi(client, GooglePlaySessionProvider(client, config), config)
            for (pkg in PACKAGES) {
                println("== $pkg")
                // vc=0 构造 app，downloadMeta 内部走 bulkDetails 补 vc
                val app = MarketAppInfo(
                    appId = 0, packageName = pkg, displayName = pkg, publisherName = "",
                    versionName = "", versionCode = 0, icon = "", apkSize = 0, ratingScore = 0.0,
                    source = AppSource.GOOGLE_PLAY,
                )
                val meta = api.downloadMeta(app)
                val uri = URI(meta.url)
                println(
                    "meta url host=${uri.host} path=${uri.path} queryKeys=" +
                        (uri.query?.split('&')?.map { it.substringBefore('=') } ?: emptyList<String>()),
                )
                println("parts=${meta.parts.map { "${it.name}/${it.type}/${it.size}" }} totalSize=${meta.size}")
                println(
                    "requestHeaders keys=${meta.requestHeaders.keys} cookieNames=" +
                        (meta.requestHeaders[HttpHeaders.Cookie]?.split(';')?.map { it.trim().substringBefore('=') }
                            ?: emptyList<String>()),
                )
                // split 包地址必须是 https URL，不能是 hash
                assertTrue(meta.parts.all { it.url.startsWith("https://") }, "part url not https: ${meta.parts}")
                // 复制直链形态：无 Cookie/特殊头 Range 应能拿到 APK 头
                probeRange(client, "noHeaders", meta.url)
                val scan = RemoteRangeHardeningScanner(client).scan(meta)
                println(
                    "scan status=${scan.verdict.status} vendor=${scan.verdict.vendor} " +
                        "apkSize=${scan.apkSize} fakeCheckDone=${scan.verdict.fakeCheckDone} " +
                        "evidence=${scan.verdict.evidence}",
                )
                assertTrue(scan.apkSize > 0)
            }
        } finally {
            client.close()
        }
    }

    private suspend fun probeRange(client: HttpClient, label: String, url: String) {
        client.prepareGet(url) {
            header(HttpHeaders.AcceptEncoding, "identity")
            header(HttpHeaders.Range, "bytes=0-3")
        }.execute { response ->
            val bytes = ByteArray(4)
            val count = response.bodyAsChannel().readAvailable(bytes)
            println(
                "$label HTTP ${response.status.value} contentRange=" +
                    "${response.headers[HttpHeaders.ContentRange]} " +
                    "magic=${bytes.take(count).joinToString("") { "%02x".format(it) }} " +
                    "finalHost=${response.call.request.url.host}",
            )
            assertEquals(206, response.status.value)
            assertTrue(bytes.contentEquals(byteArrayOf(0x50, 0x4b, 0x03, 0x04)))
        }
    }

    private companion object {
        const val ENABLE_ENV = "APPMARKET_LIVE_GOOGLEPLAY_SCAN"
        val PACKAGES = listOf("com.tencent.mm", "com.whatsapp")
    }
}
