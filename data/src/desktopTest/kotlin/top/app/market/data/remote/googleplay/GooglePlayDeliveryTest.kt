package top.app.market.data.remote.googleplay

import kotlin.test.Test
import kotlin.test.assertEquals

class GooglePlayDeliveryTest {
    @Test
    fun splitUrlComesFromField5NotHashField4() {
        // 2026-12-29 实测结构：split field4=hash(27字符)，field5=下载URL
        val split = PbWriter().apply {
            string(1, "config.arm64_v8a")
            varint(2, 171132952L)
            string(4, "K1WRdPckHdbYieUnjgVvDcgCykc")
            string(5, "https://play.googleapis.com/download/by-token/download?token=abc&cpn=xyz")
        }.toByteArray()
        val cookie = PbWriter().apply {
            string(1, "a")
            string(2, "b")
        }.toByteArray()
        val data = PbWriter().apply {
            varint(1, 223411240L)
            string(3, "https://play.googleapis.com/download/by-token/download?token=base&cpn=xyz")
            bytes(5, cookie)
            bytes(15, split)
        }.toByteArray()

        val delivery = parseGooglePlayDelivery(PbMessage.parse(data))
        assertEquals(223411240L, delivery.baseSize)
        assertEquals(1, delivery.splits.size)
        assertEquals("config.arm64_v8a", delivery.splits[0].name)
        assertEquals(
            "https://play.googleapis.com/download/by-token/download?token=abc&cpn=xyz",
            delivery.splits[0].url,
        )
        assertEquals(171132952L, delivery.splits[0].size)
        assertEquals(listOf("a" to "b"), delivery.cookies)
    }

    @Test
    fun splitWithoutHttpsUrlIsDropped() {
        val split = PbWriter().apply {
            string(1, "config.xxhdpi")
            varint(2, 100L)
            string(4, "somehashvalue0123456789abcd")
        }.toByteArray()
        val data = PbWriter().apply {
            varint(1, 1000L)
            string(3, "https://play.googleapis.com/download/by-token/download?token=base")
            bytes(15, split)
        }.toByteArray()

        val delivery = parseGooglePlayDelivery(PbMessage.parse(data))
        assertEquals(emptyList(), delivery.splits)
    }
}
