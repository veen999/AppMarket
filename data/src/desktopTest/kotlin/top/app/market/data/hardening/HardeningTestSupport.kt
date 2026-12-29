package top.app.market.data.hardening

import top.app.market.data.local.BooleanPreferenceKey
import top.app.market.data.local.PreferenceChanges
import top.app.market.data.local.PreferencesDataSource
import top.app.market.data.local.StringPreferenceKey
import top.app.market.domain.model.download.DownloadMeta
import top.app.market.domain.model.download.DownloadPart
import top.app.market.domain.model.market.AppCategory
import top.app.market.domain.model.market.AppComments
import top.app.market.domain.model.market.AppDetail
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.AppSubCategory
import top.app.market.domain.model.market.CategoryOption
import top.app.market.domain.model.market.GameRanking
import top.app.market.domain.model.market.GameSubCategory
import top.app.market.domain.model.market.HistoricalVersion
import top.app.market.domain.model.market.HistoricalVersionPage
import top.app.market.domain.model.market.MarketAppInfo
import top.app.market.domain.model.market.SearchPage
import top.app.market.domain.model.today.TodayArticle
import top.app.market.domain.model.today.TodayFeedPage
import top.app.market.domain.model.update.ManualUpdateRequest
import top.app.market.domain.model.update.ManualUpdateResult
import top.app.market.domain.repository.MarketSourceRepository
import top.app.market.domain.repository.WandoujiaRepository
import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flowOf
import java.io.ByteArrayOutputStream
import java.util.Properties
import java.util.zip.CRC32
import java.util.zip.Deflater

/** 内存版加固库（foreign_keys 开，验证级联删除等真实约束）。 */
internal fun inMemoryHardeningStore(): HardeningDatabaseStore {
    val driver = JdbcSqliteDriver(
        url = JdbcSqliteDriver.IN_MEMORY,
        properties = Properties().apply { setProperty("foreign_keys", "true") },
        schema = top.app.market.data.hardening.db.HardeningDatabase.Schema,
    )
    return HardeningDatabaseStore(driver)
}

internal suspend fun waitUntil(timeoutMs: Long = 10_000, condition: () -> Boolean) {
    val deadline = System.currentTimeMillis() + timeoutMs
    while (!condition()) {
        check(System.currentTimeMillis() < deadline) { "waitUntil 超时" }
        delay(20)
    }
}

internal class FakePreferencesDataSource : PreferencesDataSource {
    private val strings = mutableMapOf<String, String>()
    private val booleans = mutableMapOf<String, Boolean>()

    override fun observe(key: StringPreferenceKey): Flow<String?> =
        flowOf(strings["${key.namespace}.${key.name}"])

    override fun observe(key: BooleanPreferenceKey): Flow<Boolean> =
        flowOf(booleans["${key.namespace}.${key.name}"] ?: key.default)

    override suspend fun update(namespace: String, changes: PreferenceChanges) {
        changes.strings.forEach { (key, value) ->
            val name = "$namespace.${key.name}"
            if (value == null) strings.remove(name) else strings[name] = value
        }
        changes.booleans.forEach { (key, value) ->
            val name = "$namespace.${key.name}"
            if (value == null) booleans.remove(name) else booleans[name] = value
        }
    }
}

internal fun testApp(
    packageName: String = "com.example.app",
    versionCode: Long = 100L,
    source: AppSource = AppSource.XIAOMI,
    apkSize: Long = 1_000_000L,
    appId: Long = 1L,
    openLink: String = "",
): MarketAppInfo = MarketAppInfo(
    appId = appId,
    packageName = packageName,
    displayName = "示例应用-$packageName",
    publisherName = "示例",
    versionName = "1.0",
    versionCode = versionCode,
    icon = "https://example.com/icon.png",
    apkSize = apkSize,
    ratingScore = 0.0,
    openLink = openLink,
    source = source,
)

internal class FakeMarketSourceRepository : MarketSourceRepository {
    var categoryAppsCalls = 0
    var searchCalls = 0
    var downloadMetaCalls = 0
    var categoryItems: Map<Pair<AppSource, AppCategory>, List<MarketAppInfo>> = emptyMap()
    /** 分页枚举测试：自定义每页返回（null 时走 categoryItems 单页）。 */
    var categoryPageHandler: ((
        source: AppSource,
        category: AppCategory,
        subCategory: AppSubCategory,
        ranking: GameRanking,
        gameSubCategory: GameSubCategory,
        optionId: String?,
        page: Int,
    ) -> SearchPage)? = null
    var searchHandler: ((source: AppSource, keyword: String, page: Int) -> SearchPage)? = null
    var categoryOptionsItems: Map<Pair<AppSource, AppCategory>, List<CategoryOption>> = emptyMap()
    /** downloadMeta 解析出的真实 versionCode（模拟小米分类列表 versionCode=0）。 */
    var metaVersionByPackage: Map<String, Long> = emptyMap()
    var metaHashByPackage: Map<String, String> = emptyMap()

    override suspend fun search(source: AppSource, keyword: String, page: Int): SearchPage {
        searchCalls++
        return searchHandler?.invoke(source, keyword, page) ?: SearchPage(emptyList(), false)
    }

    override suspend fun categoryApps(
        source: AppSource,
        category: AppCategory,
        subCategory: AppSubCategory,
        ranking: GameRanking,
        gameSubCategory: GameSubCategory,
        optionId: String?,
        page: Int,
    ): SearchPage {
        categoryAppsCalls++
        categoryPageHandler?.let {
            return it(source, category, subCategory, ranking, gameSubCategory, optionId, page)
        }
        return SearchPage(categoryItems[source to category] ?: emptyList(), false)
    }

    override suspend fun categoryOptions(
        source: AppSource,
        category: AppCategory,
    ): List<CategoryOption> = categoryOptionsItems[source to category] ?: emptyList()

    override suspend fun appDetail(
        source: AppSource,
        appId: Long,
        packageName: String,
        externalQuery: String?,
        displayName: String?,
    ): AppDetail = error("not used")

    override suspend fun appComments(source: AppSource, app: MarketAppInfo): AppComments =
        AppComments(emptyList(), 0L)

    override suspend fun sameDeveloperApps(
        source: AppSource,
        app: MarketAppInfo,
    ): List<MarketAppInfo> = emptyList()

    override suspend fun downloadMeta(
        source: AppSource,
        app: MarketAppInfo,
        keyword: String,
    ): DownloadMeta {
        downloadMetaCalls++
        return DownloadMeta(
            appId = app.appId,
            packageName = app.packageName,
            displayName = app.displayName,
            versionName = app.versionName,
            versionCode = metaVersionByPackage[app.packageName] ?: app.versionCode,
            url = "https://example.com/${app.packageName}.apk",
            size = app.apkSize,
            parts = listOf(
                DownloadPart("", "base", "https://example.com/${app.packageName}.apk", app.apkSize,
                    hash = metaHashByPackage[app.packageName] ?: ""),
            ),
            icon = app.icon,
            source = source,
        )
    }

    override suspend fun downloadUpdateMeta(source: AppSource, app: MarketAppInfo): DownloadMeta =
        downloadMeta(source, app)

    override suspend fun loadReconciledCachedUpdates(): List<MarketAppInfo> = emptyList()

    override fun checkUpdatesFlow(source: AppSource): Flow<List<MarketAppInfo>> =
        MutableStateFlow(emptyList())

    override suspend fun checkManualUpdate(
        source: AppSource,
        request: ManualUpdateRequest,
    ): ManualUpdateResult = error("not used")

    override suspend fun goldMiFeed(
        source: AppSource,
        page: Int,
        pageSize: Int,
    ): TodayFeedPage = TodayFeedPage(emptyList(), false)

    override suspend fun todayArticle(source: AppSource, rId: String): TodayArticle =
        error("not used")
}

internal class FakeWandoujiaRepository : WandoujiaRepository {
    override suspend fun search(keyword: String, page: Int): SearchPage =
        SearchPage(emptyList(), false)

    override suspend fun appDetail(appId: Long): AppDetail = error("not used")

    override suspend fun downloadMeta(app: MarketAppInfo): DownloadMeta = DownloadMeta(
        appId = app.appId,
        packageName = app.packageName,
        displayName = app.displayName,
        versionName = app.versionName,
        versionCode = app.versionCode,
        url = "https://example.com/${app.packageName}.apk",
        size = app.apkSize,
        icon = app.icon,
        source = AppSource.WANDOUJIA,
    )

    override suspend fun checkUpdates(): List<MarketAppInfo> = emptyList()

    override suspend fun historicalVersions(
        appId: Long,
        packageName: String,
        offset: Int,
    ): HistoricalVersionPage = HistoricalVersionPage(emptyList(), null)

    override fun historicalDownloadMeta(version: HistoricalVersion): DownloadMeta = DownloadMeta(
        appId = version.appId,
        packageName = version.packageName,
        displayName = version.displayName,
        versionName = version.versionName,
        versionCode = version.versionCode,
        url = version.downloadUrl,
        size = version.size,
        icon = version.icon,
        source = AppSource.WANDOUJIA,
    )
}

/** 合成 APK（ZIP）构建器：stored/deflated 条目、可选强制 ZIP64 EOCD。 */
internal object TestApkBuilder {

    data class Entry(val name: String, val data: ByteArray, val deflated: Boolean = false)

    fun dexBytes(size: Int = 512, classDefsSize: Int = 0): ByteArray {
        val bytes = ByteArray(size)
        "dex\n035\u0000".toByteArray().copyInto(bytes)
        // class_defs_size 在 dex 头偏移 96
        bytes[96] = (classDefsSize and 0xFF).toByte()
        bytes[97] = ((classDefsSize shr 8) and 0xFF).toByte()
        return bytes
    }

    fun elfBytes(size: Int = 64): ByteArray {
        val bytes = ByteArray(size)
        bytes[0] = 0x7F
        bytes[1] = 'E'.code.toByte()
        bytes[2] = 'L'.code.toByte()
        bytes[3] = 'F'.code.toByte()
        return bytes
    }

    /** 带 360 企业版特征库的合成 APK。 */
    fun protectedApk(
        dex: ByteArray = dexBytes(),
        soData: ByteArray = elfBytes(),
        extraEntries: List<Entry> = emptyList(),
        zip64: Boolean = false,
        deflateDex: Boolean = false,
    ): ByteArray = build(
        listOf(
            Entry("classes.dex", dex, deflated = deflateDex),
            Entry("lib/arm64-v8a/libjiagu_vip_a64.so", soData),
        ) + extraEntries,
        zip64 = zip64,
    )

    fun build(entries: List<Entry>, zip64: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream()
        val central = ByteArrayOutputStream()
        for (entry in entries) {
            val nameBytes = entry.name.toByteArray()
            val method = if (entry.deflated) 8 else 0
            val compressed = if (entry.deflated) deflateRaw(entry.data) else entry.data
            val crc = CRC32().apply { update(entry.data) }.value
            val localOffset = out.size().toLong()
            // 本地头
            out.writeIntLE(0x04034b50)
            out.writeShortLE(20)
            out.writeShortLE(0x0800) // UTF-8 文件名
            out.writeShortLE(method)
            out.writeShortLE(0)
            out.writeShortLE(0)
            out.writeIntLE(crc.toInt())
            out.writeIntLE(compressed.size)
            out.writeIntLE(entry.data.size)
            out.writeShortLE(nameBytes.size)
            out.writeShortLE(0)
            out.write(nameBytes)
            out.write(compressed)
            // 中央目录
            central.writeIntLE(0x02014b50)
            central.writeShortLE(20)
            central.writeShortLE(20)
            central.writeShortLE(0x0800)
            central.writeShortLE(method)
            central.writeShortLE(0)
            central.writeShortLE(0)
            central.writeIntLE(crc.toInt())
            central.writeIntLE(compressed.size)
            central.writeIntLE(entry.data.size)
            central.writeShortLE(nameBytes.size)
            central.writeShortLE(0) // extra
            central.writeShortLE(0) // comment
            central.writeShortLE(0) // disk
            central.writeShortLE(0) // internal attrs
            central.writeIntLE(0) // external attrs
            central.writeIntLE(localOffset.toInt())
            central.write(nameBytes)
        }
        val cdOffset = out.size().toLong()
        val cdBytes = central.toByteArray()
        out.write(cdBytes)
        if (zip64) {
            val zip64Offset = out.size().toLong()
            // ZIP64 EOCD
            out.writeIntLE(0x06064b50)
            out.writeLongLE(44) // 记录大小（不含签名与本字段）
            out.writeShortLE(45)
            out.writeShortLE(45)
            out.writeIntLE(0)
            out.writeIntLE(0)
            out.writeLongLE(entries.size.toLong())
            out.writeLongLE(entries.size.toLong())
            out.writeLongLE(cdBytes.size.toLong())
            out.writeLongLE(cdOffset)
            // ZIP64 locator
            out.writeIntLE(0x07064b50)
            out.writeIntLE(0)
            out.writeLongLE(zip64Offset)
            out.writeIntLE(1)
            // 普通 EOCD 占位哨兵
            out.writeIntLE(0x06054b50)
            out.writeShortLE(0)
            out.writeShortLE(0)
            out.writeShortLE(0xFFFF)
            out.writeShortLE(0xFFFF)
            out.writeIntLE(-1)
            out.writeIntLE(-1)
            out.writeShortLE(0)
        } else {
            out.writeIntLE(0x06054b50)
            out.writeShortLE(0)
            out.writeShortLE(0)
            out.writeShortLE(entries.size)
            out.writeShortLE(entries.size)
            out.writeIntLE(cdBytes.size)
            out.writeIntLE(cdOffset.toInt())
            out.writeShortLE(0)
        }
        return out.toByteArray()
    }

    private fun deflateRaw(data: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.DEFAULT_COMPRESSION, true)
        deflater.setInput(data)
        deflater.finish()
        val buffer = ByteArray(data.size + 64)
        val count = deflater.deflate(buffer)
        deflater.end()
        return buffer.copyOf(count)
    }

    private fun ByteArrayOutputStream.writeShortLE(value: Int) {
        write(value and 0xFF)
        write((value shr 8) and 0xFF)
    }

    private fun ByteArrayOutputStream.writeIntLE(value: Int) {
        write(value and 0xFF)
        write((value shr 8) and 0xFF)
        write((value shr 16) and 0xFF)
        write((value shr 24) and 0xFF)
    }

    private fun ByteArrayOutputStream.writeLongLE(value: Long) {
        for (i in 0 until 8) write(((value shr (i * 8)) and 0xFF).toInt())
    }
}
