package top.app.market.domain.repository

import top.app.market.domain.hardening.HardeningCategory
import top.app.market.domain.hardening.HardeningImportPreview
import top.app.market.domain.hardening.HardeningKey
import top.app.market.domain.hardening.HardeningQuery
import top.app.market.domain.hardening.HardeningQueueState
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningScanPriority
import top.app.market.domain.hardening.HardeningSettings
import top.app.market.domain.hardening.HardeningStats
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.HistoricalVersion
import top.app.market.domain.model.market.MarketAppInfo
import kotlinx.coroutines.flow.StateFlow

/**
 * 加固识别仓库：SQLite 记录存储 + 持久化扫描队列 + 导入导出。
 * UI 读 [records] 渲染标签（已加载窗口的缓存），栏目走 [queryRecords] 分页查库；
 * 扫描由 ensure/scanNow 系列触发，启动自动扫描走 [startAutoScan]。
 */
interface HardeningRepository {

    /** 已加载记录缓存（key = 渠道+包名+versionCode），列表/详情标签读这里。 */
    val records: StateFlow<Map<HardeningKey, HardeningRecord>>

    /** 设置快照（渠道默认全关、应用优先、线程数默认 4）。 */
    val settings: StateFlow<HardeningSettings>

    /** 正在扫描的 key 集合（UI 显示识别中）。 */
    val scanning: StateFlow<Set<HardeningKey>>

    /** 队列进度。 */
    val queueState: StateFlow<HardeningQueueState>

    /** 记录总数（设置页展示，查库刷新）。 */
    val recordCount: StateFlow<Long>

    suspend fun setChannelEnabled(source: AppSource, enabled: Boolean)
    suspend fun setPriority(priority: HardeningScanPriority)
    suspend fun setThreadCount(count: Int)
    suspend fun setWifiOnly(value: Boolean)
    suspend fun setPaused(value: Boolean)

    /** 查缓存记录（不查库）；无记录返回 null。 */
    fun recordFor(source: AppSource?, packageName: String, versionCode: Long): HardeningRecord?

    /**
     * 详情/列表打开时载入记录：先查缓存，miss 查 DB 并回填缓存（缓存只装最近
     * 窗口，旧记录不在缓存时靠这里命中）。精确键 miss 时按渠道+包名取最近一条，
     * 仅当 [versionName] 与记录相同（或 versionCode/versionName 都未知）才返回，
     * 避免把旧版本结论套到新版本上。无匹配返回 null。
     */
    suspend fun loadRecord(
        source: AppSource?,
        packageName: String,
        versionCode: Long,
        versionName: String = "",
    ): HardeningRecord? = recordFor(source, packageName, versionCode)

    /** 栏目分页查询（SQL 分页，不全量加载）。 */
    suspend fun queryRecords(query: HardeningQuery): List<HardeningRecord>

    /** 栏目统计 + 厂商列表（筛选 chips，厂商名 to 数量，按数量降序）。 */
    suspend fun stats(): HardeningStats
    suspend fun vendorCounts(): List<Pair<String, Long>>

    /**
     * 确保列表应用被识别：已有确定记录跳过、负缓存内跳过，其余入队。
     * [category] 决定软件/游戏优先级排序。
     */
    fun ensureScanned(apps: List<MarketAppInfo>, category: HardeningCategory = HardeningCategory.APP)

    /** 详情页/手动「立即识别」：强制扫一个（绕过负缓存与渠道开关）。 */
    fun scanNow(app: MarketAppInfo)

    /** 历史版本行识别（豌豆荚渠道键，逐 versionCode 独立）。 */
    fun ensureHistoricalScanned(versions: List<HistoricalVersion>)

    /** 历史版本手动立即识别。 */
    fun scanHistoricalNow(version: HistoricalVersion)

    /** 打开应用后自动扫描已启用渠道（全关时零请求）；重复调用只生效一次。 */
    fun startAutoScan()

    /** 扫描全部已安装应用 + 已保存安装包（零流量），返回扫到的条数。 */
    suspend fun scanInstalledAndSaved(onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }): Int

    /** 导出 JSON v1 文本。[onlyProtected] 时只导已加固。 */
    suspend fun exportJson(onlyProtected: Boolean = false): String

    /** 解析并预览导入（不写库）；格式非法抛 [IllegalArgumentException] 带原因。 */
    suspend fun previewImport(json: String): HardeningImportPreview

    /** 应用预览结果事务落库，返回写入条数。 */
    suspend fun applyImport(preview: HardeningImportPreview): Int

    suspend fun clearAll()
}
