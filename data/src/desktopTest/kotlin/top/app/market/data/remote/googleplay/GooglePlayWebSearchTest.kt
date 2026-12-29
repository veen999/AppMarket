package top.app.market.data.remote.googleplay

import kotlin.test.Test
import kotlin.test.assertEquals

class GooglePlayWebSearchTest {
    @Test
    fun extractsPackagesInOrderAndDedupes() {
        val html = """
            <a href="/store/apps/details?id=com.tencent.mm&hl=zh-CN">WeChat</a>
            <a href="/store/apps/details?id=com.whatsapp">WhatsApp</a>
            <a href="/store/apps/details?id=com.tencent.mm">again</a>
            <a href="/store/apps/details?id=org.telegram.messenger">Telegram</a>
        """.trimIndent()
        assertEquals(
            listOf("com.tencent.mm", "com.whatsapp", "org.telegram.messenger"),
            parseWebSearchPackages(html),
        )
    }

    @Test
    fun emptyHtmlYieldsEmpty() {
        assertEquals(emptyList(), parseWebSearchPackages("<html></html>"))
    }
}
