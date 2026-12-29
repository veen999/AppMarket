package top.app.market.domain.hardening

import top.app.market.domain.model.market.AppSource
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HardeningMergeTest {

    private fun record(
        source: AppSource? = AppSource.XIAOMI,
        packageName: String = "com.example.app",
        versionCode: Long = 100,
        status: HardeningStatus = HardeningStatus.PROTECTED,
        vendor: String? = "360企业版",
        method: HardeningMethod = HardeningMethod.REMOTE_RANGE,
        scannedAt: Long = 1000,
        appName: String = "",
        icon: String = "",
        appId: Long = 0,
        openLink: String = "",
        versionName: String = "",
        apkSize: Long = 0,
    ): HardeningRecord = HardeningRecord(
        packageName = packageName,
        versionCode = versionCode,
        versionName = versionName,
        apkSize = apkSize,
        status = status,
        vendor = vendor,
        method = method,
        source = source,
        appName = appName,
        icon = icon,
        scannedAt = scannedAt,
        appId = appId,
        openLink = openLink,
    )

    @Test
    fun keyIncludesChannelPackageVersion() {
        assertEquals(
            HardeningKey("xiaomi", "com.example.app", 100),
            record().key,
        )
        // 本地/导入无渠道为空串
        assertEquals("", record(source = null).key.channel)
        // 同包不同渠道、不同版本是不同键
        assertFalse(record().key == record(source = null).key)
        assertFalse(record().key == record(versionCode = 101).key)
    }

    @Test
    fun methodPriorityLocalOverRemoteOverImported() {
        val importedNew = record(method = HardeningMethod.IMPORTED, scannedAt = 9999)
        val remoteOld = record(method = HardeningMethod.REMOTE_RANGE, scannedAt = 1)
        val localOldest = record(method = HardeningMethod.LOCAL, scannedAt = 0)
        assertEquals(
            HardeningMethod.REMOTE_RANGE,
            HardeningMerge.merge(importedNew, remoteOld).method,
        )
        assertEquals(
            HardeningMethod.REMOTE_RANGE,
            HardeningMerge.merge(remoteOld, importedNew).method,
        )
        assertEquals(
            HardeningMethod.LOCAL,
            HardeningMerge.merge(remoteOld, localOldest).method,
        )
        assertEquals(
            HardeningMethod.LOCAL,
            HardeningMerge.merge(localOldest, importedNew).method,
        )
    }

    @Test
    fun sameLevelNewerWins() {
        val old = record(vendor = "360加固", scannedAt = 100)
        val new = record(vendor = "360企业版", scannedAt = 200)
        assertEquals("360企业版", HardeningMerge.merge(old, new).vendor)
        assertEquals("360企业版", HardeningMerge.merge(new, old).vendor)
        // 同刻 incoming 胜
        val tie = record(vendor = "腾讯乐固", scannedAt = 200)
        assertEquals("腾讯乐固", HardeningMerge.merge(new, tie).vendor)
    }

    @Test
    fun unknownNeverOverwritesDetermined() {
        val determined = record(
            status = HardeningStatus.NONE_DETECTED,
            vendor = null,
            method = HardeningMethod.IMPORTED,
            scannedAt = 1,
        )
        val unknownLocalNew = record(
            status = HardeningStatus.UNKNOWN,
            vendor = null,
            method = HardeningMethod.LOCAL,
            scannedAt = 9999,
        )
        val merged = HardeningMerge.merge(determined, unknownLocalNew)
        assertEquals(HardeningStatus.NONE_DETECTED, merged.status)
        // 反过来：已有 UNKNOWN，确定结论（哪怕导入/更旧）覆盖它
        val merged2 = HardeningMerge.merge(unknownLocalNew, determined)
        assertEquals(HardeningStatus.NONE_DETECTED, merged2.status)
    }

    @Test
    fun conflictMarkedAndSnapshotFilled() {
        val existing = record(
            vendor = "360加固",
            method = HardeningMethod.LOCAL,
            appName = "",
            icon = "",
            versionName = "",
            apkSize = 0,
        )
        val incoming = record(
            vendor = "腾讯乐固",
            method = HardeningMethod.IMPORTED,
            scannedAt = 9999,
            appName = "示例应用",
            icon = "https://example.com/icon.png",
            versionName = "1.0.0",
            apkSize = 12345,
        )
        val merged = HardeningMerge.merge(existing, incoming)
        // 本地胜者保留，冲突标记，展示快照用败者补齐
        assertEquals("360加固", merged.vendor)
        assertTrue(merged.conflict)
        assertEquals("示例应用", merged.appName)
        assertEquals("https://example.com/icon.png", merged.icon)
        assertEquals("1.0.0", merged.versionName)
        assertEquals(12345L, merged.apkSize)
        // 同厂商不算冲突
        val same = HardeningMerge.merge(
            record(vendor = "360加固"),
            record(vendor = "360加固", scannedAt = 2000),
        )
        assertFalse(same.conflict)
    }

    @Test
    fun appIdAndOpenLinkFilledFromLoser() {
        // 胜者（本地）无 appId/openLink，败者（远程）有：补齐，栏目点详情才打得开
        val local = record(method = HardeningMethod.LOCAL)
        val remote = record(
            method = HardeningMethod.REMOTE_RANGE,
            scannedAt = 9999,
            appId = 42,
            openLink = "https://example.com/app.apk",
        )
        val merged = HardeningMerge.merge(local, remote)
        assertEquals(42L, merged.appId)
        assertEquals("https://example.com/app.apk", merged.openLink)
        // 胜者已有则不被败者覆盖
        val merged2 = HardeningMerge.merge(
            record(method = HardeningMethod.LOCAL, appId = 7, openLink = "https://a"),
            remote,
        )
        assertEquals(7L, merged2.appId)
        assertEquals("https://a", merged2.openLink)
    }

    @Test
    fun previewCounts() {
        val existing = mapOf(
            record(packageName = "com.a").key to record(packageName = "com.a"),
            record(packageName = "com.b").key to record(packageName = "com.b"),
            record(packageName = "com.c").key to record(packageName = "com.c"),
            record(packageName = "com.d").key to record(
                packageName = "com.d",
                method = HardeningMethod.LOCAL,
            ),
        )
        val incoming = listOf(
            record(packageName = "com.new"), // 新增
            record(packageName = "com.a", scannedAt = 2000), // 同级更新 -> updated
            record(packageName = "com.b", vendor = "腾讯乐固", scannedAt = 2000), // 冲突
            record(packageName = "com.c", scannedAt = 500), // 更旧 -> skipped
            record(
                packageName = "com.d",
                method = HardeningMethod.IMPORTED,
                scannedAt = 9999,
            ), // 低优先级同厂商 -> skipped
        )
        val preview = HardeningMerge.preview(existing, incoming)
        assertEquals(1, preview.added)
        assertEquals(1, preview.updated)
        assertEquals(1, preview.conflicts)
        assertEquals(2, preview.skipped)
        assertEquals(3, preview.merged.size)
        val conflicted = preview.merged.first { it.packageName == "com.b" }
        assertEquals("腾讯乐固", conflicted.vendor)
        assertTrue(conflicted.conflict)
    }

    @Test
    fun previewDedupesSameBatch() {
        val incoming = listOf(
            record(scannedAt = 100),
            record(vendor = "腾讯乐固", scannedAt = 200),
        )
        val preview = HardeningMerge.preview(emptyMap(), incoming)
        assertEquals(1, preview.added)
        assertEquals(1, preview.merged.size)
        assertEquals("腾讯乐固", preview.merged[0].vendor)
    }

    @Test
    fun historyVersionsDoNotOverwriteEachOther() {
        // 历史版本逐 versionCode 独立：导入新版本不覆盖旧版本记录
        val v100 = record(versionCode = 100, vendor = "360加固")
        val v101 = record(versionCode = 101, vendor = "腾讯乐固", scannedAt = 2000)
        val preview = HardeningMerge.preview(mapOf(v100.key to v100), listOf(v101))
        assertEquals(1, preview.added)
        assertEquals(0, preview.updated)
        assertEquals(0, preview.conflicts)
        assertEquals(101L, preview.merged[0].versionCode)
        // 同包同版本不同渠道同样独立
        val otherChannel = record(source = null, versionCode = 100, vendor = "腾讯乐固")
        val preview2 = HardeningMerge.preview(mapOf(v100.key to v100), listOf(otherChannel))
        assertEquals(1, preview2.added)
        assertEquals(0, preview2.conflicts)
    }

    @Test
    fun mergeWithNoExistingReturnsIncoming() {
        val incoming = record()
        assertEquals(incoming, HardeningMerge.merge(null, incoming))
    }
}
