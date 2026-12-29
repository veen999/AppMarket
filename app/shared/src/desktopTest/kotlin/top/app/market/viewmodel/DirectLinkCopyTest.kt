package top.app.market.viewmodel

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DirectLinkCopyTest {
    @Test
    fun xiaomiAccelerateHostSwappedForCopy() {
        assertEquals(
            "https://fgb0.market.xiaomi.com/download/AppStore/abc",
            directLinkForCopy("https://pfga-accelerate.market.xiaomi.com/download/AppStore/abc"),
        )
        assertEquals(
            "https://cdn.example.com/a.apk?sign=x",
            directLinkForCopy("https://cdn.example.com/a.apk?sign=x"),
        )
    }

    @Test
    fun signedHeaderLinksDetected() {
        assertTrue(needsSignedHeaders(mapOf("sign" to "x", "User-Agent" to "y")))
        assertTrue(needsSignedHeaders(mapOf("SG" to "x")))
        assertFalse(needsSignedHeaders(mapOf("User-Agent" to "y", "ref" to "detail")))
        assertFalse(needsSignedHeaders(emptyMap()))
    }
}
