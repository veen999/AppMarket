package top.app.market.data.hardening

import top.app.market.data.hardening.db.Scan_task
import top.app.market.data.local.BooleanPreferenceKey
import top.app.market.data.local.PreferencesDataSource
import top.app.market.data.local.StringPreferenceKey
import top.app.market.data.platform.debugLog
import top.app.market.domain.hardening.HardeningCategory
import top.app.market.domain.hardening.HardeningDetector
import top.app.market.domain.hardening.HardeningImportPreview
import top.app.market.domain.hardening.HardeningKey
import top.app.market.domain.hardening.HardeningMerge
import top.app.market.domain.hardening.HardeningMethod
import top.app.market.domain.hardening.HardeningQuery
import top.app.market.domain.hardening.HardeningQueueState
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningScanPriority
import top.app.market.domain.hardening.normalizedApkMd5
import top.app.market.domain.hardening.normalizedApkSha256
import top.app.market.domain.hardening.HardeningSettings
import top.app.market.domain.hardening.HardeningStats
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.model.market.AppCategory
import top.app.market.domain.model.market.AppSubCategory
import top.app.market.domain.model.market.GameRanking
import top.app.market.domain.model.market.GameSubCategory
import top.app.market.domain.model.market.SearchPage
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.HistoricalVersion
import top.app.market.domain.model.market.MarketAppInfo
import top.app.market.domain.repository.HardeningRepository
import top.app.market.domain.repository.InstalledPackagesRepository
import top.app.market.domain.repository.MarketSourceRepository
import top.app.market.domain.repository.WandoujiaRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.Clock

/**
 * 加固识别仓库实现：SQLDelight 记录库 + 持久化 scan_task 队列 + 线程池调度。
 *
 * - 设置存 PreferencesDataSource（渠道开关默认全关）；记录/队列进 SQLite。
 * - 调度：持久化有界优先级队列（手动 > 详情/列表 > 软件/游戏优先 > 自动，同级 FIFO），
 *   并发上限 = 设置线程数（1–16，改动即时作用于后续调度，不写死）。
 * - 跳过：确定记录跳过；UNKNOWN 负缓存 TTL 内跳过；手动绕过；apkSize 变化重扫。
 * - 每渠道限流熔断：连续失败指数退避暂停该渠道自动任务，不连累其它渠道。
 * - 进程重启回收 running 任务继续跑。
 */
internal class HardeningRepositoryImpl(
    private val preferences: PreferencesDataSource,
    private val store: HardeningDatabaseStore,
    private val marketSource: MarketSourceRepository,
    private val wandoujia: WandoujiaRepository,
    private val installedPackages: InstalledPackagesRepository,
    private val remoteScanner: HardeningRemoteScanner,
    private val localScanner: HardeningLocalScanner,
    private val savedScanner: SavedPackageHardeningScanner,
    private val networkState: HardeningNetworkState,
    private val scope: CoroutineScope,
    private val clock: () -> Long = { Clock.System.now().toEpochMilliseconds() },
    private val config: Config = Config(),
    private val installedApkHash: top.app.market.domain.repository.InstalledApkHashRepository? = null,
) : HardeningRepository {

    internal data class Config(
        val negativeCacheTtlMs: Long = 24L * 60 * 60 * 1000,
        // 全量枚举一个渠道就是上万任务，上限要够大；枚举边拉边入队并在接近上限时等待消化，不丢任务
        val maxPendingTasks: Int = 50_000,
        /** 单个分类/关键词分页安全上限，防源站 hasMore 恒真死循环。 */
        val autoScanMaxPages: Int = 500,
        /** 队列背压等待轮询间隔。 */
        val autoScanBackpressurePollMs: Long = 1_000L,
        val circuitFailureThreshold: Int = 5,
        val circuitBasePauseMs: Long = 5L * 60 * 1000,
        val maxAttempts: Int = 3,
        val retryBaseDelayMs: Long = 30_000L,
        val cacheWindow: Int = 2_000,
        val schedulerPollMs: Long = 1_000L,
        /** versionCode 未知（小米分类列表恒为 0）的任务完成/失败后多久内不重复解析。 */
        val unresolvedRecheckMs: Long = 12L * 60 * 60 * 1000,
    )

    private val _records = MutableStateFlow<Map<HardeningKey, HardeningRecord>>(emptyMap())
    override val records: StateFlow<Map<HardeningKey, HardeningRecord>> = _records.asStateFlow()

    private val _settings = MutableStateFlow(HardeningSettings())
    override val settings: StateFlow<HardeningSettings> = _settings.asStateFlow()

    private val _scanning = MutableStateFlow<Set<HardeningKey>>(emptySet())
    override val scanning: StateFlow<Set<HardeningKey>> = _scanning.asStateFlow()

    private val _queueState = MutableStateFlow(HardeningQueueState())
    override val queueState: StateFlow<HardeningQueueState> = _queueState.asStateFlow()

    private val _recordCount = MutableStateFlow(0L)
    override val recordCount: StateFlow<Long> = _recordCount.asStateFlow()

    private val dbMutex = Mutex()

    /** loadRecord 查 DB 无匹配的负缓存（本会话），防列表滚动反复查库；新记录落缓存时清同包条目。 */
    private val loadRecordMisses = MutableStateFlow<Set<String>>(emptySet())
    private val settingsLoaded = CompletableDeferred<Unit>()
    private val wakeup = Channel<Unit>(Channel.CONFLATED)
    private val runningJobs = mutableMapOf<HardeningKey, Job>()
    private val runningLock = Mutex()
    private val circuits = mutableMapOf<String, Circuit>()
    private val circuitLock = Mutex()
    private val counterLock = Mutex()
    private var doneThisSession = 0
    private var failedThisSession = 0
    private val autoScanOnce = Mutex()

    private data class Circuit(var consecutiveFailures: Int = 0, var pausedUntil: Long = 0L)

    init {
        scope.launch {
            try {
                loadSettings()
            } catch (error: Throwable) {
                if (error is CancellationException) throw error
                debugLog("Hardening") { "load settings failed: $error" }
            } finally {
                settingsLoaded.complete(Unit)
            }
            runCatching {
                val now = clock()
                db {
                    it.recoverRunningTasks(now)
                    it.cleanupFinishedTasks(now - FINISHED_TASK_RETENTION_MS)
                }
                val recent = db { it.recentRecords(config.cacheWindow.toLong()) }
                _records.value = buildMap {
                    for (record in recent) {
                        put(record.key, record)
                        // 列表项 versionCode 可能为 0（小米分类接口不给）：别名键让标签能命中
                        val recordSource = record.source
                        if (record.versionCode > 0L && recordSource != null) {
                            val alias = HardeningKey(recordSource.token, record.packageName, 0L)
                            if (alias !in this) put(alias, record)
                        }
                    }
                }
                refreshRecordCount()
                refreshQueueState()
            }.onFailure { error ->
                if (error is CancellationException) throw error
                debugLog("Hardening") { "init load failed: $error" }
            }
            schedulerLoop()
        }
    }

    // ---- 设置 ----

    private suspend fun loadSettings() {
        val channelsRaw = preferences.read(ChannelsKey)
        // 注意不能用 AppSource.parse：它默认豌豆荚；加固渠道默认全关，缺省即空集
        val channels = channelsRaw
            ?.split(',')
            ?.mapNotNull { AppSource.fromToken(it.trim()) }
            ?.toSet()
            ?: emptySet()
        val priority = runCatching {
            HardeningScanPriority.valueOf(preferences.read(PriorityKey) ?: "")
        }.getOrDefault(HardeningScanPriority.APP_FIRST)
        val threadCount = preferences.read(ThreadCountKey)?.toIntOrNull()
            ?.coerceIn(1, 16) ?: HardeningSettings().threadCount
        val wifiOnly = preferences.read(WifiOnlyKey)
        val paused = preferences.read(PausedKey)
        _settings.value = HardeningSettings(channels, priority, threadCount, wifiOnly, paused)
    }

    override suspend fun setChannelEnabled(source: AppSource, enabled: Boolean) {
        settingsLoaded.await()
        val next = _settings.value.let {
            it.copy(
                enabledChannels = if (enabled) it.enabledChannels + source
                else it.enabledChannels - source,
            )
        }
        _settings.value = next
        preferences.put(ChannelsKey, AppSource.serialize(next.enabledChannels))
        wakeup.trySend(Unit)
    }

    override suspend fun setPriority(priority: HardeningScanPriority) {
        settingsLoaded.await()
        _settings.value = _settings.value.copy(priority = priority)
        preferences.put(PriorityKey, priority.name)
    }

    override suspend fun setThreadCount(count: Int) {
        settingsLoaded.await()
        val coerced = count.coerceIn(1, 16)
        _settings.value = _settings.value.copy(threadCount = coerced)
        preferences.put(ThreadCountKey, coerced.toString())
        // 调度循环每轮读 settings.threadCount，新上限立即作用于后续任务
        wakeup.trySend(Unit)
    }

    override suspend fun setWifiOnly(value: Boolean) {
        settingsLoaded.await()
        _settings.value = _settings.value.copy(wifiOnly = value)
        preferences.put(WifiOnlyKey, value)
        wakeup.trySend(Unit)
    }

    override suspend fun setPaused(value: Boolean) {
        settingsLoaded.await()
        _settings.value = _settings.value.copy(paused = value)
        preferences.put(PausedKey, value)
        wakeup.trySend(Unit)
    }

    // ---- 查询 ----

    override fun recordFor(
        source: AppSource?,
        packageName: String,
        versionCode: Long,
    ): HardeningRecord? {
        val channel = source?.token ?: ""
        _records.value[HardeningKey(channel, packageName, versionCode)]?.let { return it }
        if (versionCode > 0L) return null
        // 列表项 versionCode 未知：回退该渠道该包最近一条记录
        return _records.value.values
            .filter { it.packageName == packageName && (it.source?.token ?: "") == channel }
            .maxByOrNull { it.scannedAt }
    }

    /**
     * 详情/列表载入：缓存 miss 查 DB 回填。缓存只装最近窗口（启动 500 条），
     * 记录多了旧记录不在缓存，栏目分页查 DB 能显示、详情只查缓存会误报未识别。
     * 精确键 miss 时回退该渠道该包最近一条，但必须版本对得上：versionName
     * 非空要求相同；versionName 空且 versionCode 已知则不回退（新版本未扫）。
     */
    override suspend fun loadRecord(
        source: AppSource?,
        packageName: String,
        versionCode: Long,
        versionName: String,
    ): HardeningRecord? {
        val channel = source?.token ?: ""
        recordFor(source, packageName, versionCode)
            ?.takeIf { it.matchesVersion(versionCode, versionName) }
            ?.let { return it }
        val negativeKey = "$channel|$packageName|$versionCode|$versionName"
        if (negativeKey in loadRecordMisses.value) return null
        val exact = if (versionCode > 0L) {
            db { it.recordByKey(HardeningKey(channel, packageName, versionCode)) }
        } else {
            null
        }
        if (exact != null) {
            updateCache(exact)
            return exact
        }
        val latest = db { it.latestRecordByChannelPackage(channel, packageName) }
        if (latest != null && latest.matchesVersion(versionCode, versionName)) {
            // 别名键挂到请求的 versionCode 上，详情/列表按精确键能命中
            updateCache(latest, aliasVersionCode = versionCode)
            return latest
        }
        loadRecordMisses.update { it + negativeKey }
        return null
    }

    /** 记录能否代表请求版本：同 versionCode，或 versionName 相同，或版本全未知。 */
    private fun HardeningRecord.matchesVersion(versionCode: Long, versionName: String): Boolean =
        this.versionCode == versionCode ||
            (versionName.isNotBlank() && this.versionName == versionName) ||
            (versionCode <= 0L && versionName.isBlank())

    override suspend fun queryRecords(query: HardeningQuery): List<HardeningRecord> =
        db { it.queryRecords(query) }

    override suspend fun stats(): HardeningStats = db { it.stats() }

    override suspend fun vendorCounts(): List<Pair<String, Long>> = db { it.vendorCounts() }

    // ---- 扫描触发 ----


    /**
     * 列表标签批量回填：一批可见应用只进一次 DB 锁、只刷一次缓存。
     * 逐个 loadRecord 时每个应用都要排队等扫描写库的锁，标签要等几秒才出。
     */
    private suspend fun loadRecordsBatch(apps: List<MarketAppInfo>) {
        val pending = apps.filter { app ->
            val hit = recordFor(app.source, app.packageName, app.versionCode)
            hit == null || !hit.matchesVersion(app.versionCode, app.versionName)
        }.filter { app ->
            val channel = app.source?.token ?: ""
            "$channel|${app.packageName}|${app.versionCode}|${app.versionName}" !in loadRecordMisses.value
        }
        if (pending.isEmpty()) return
        val found = mutableListOf<Pair<HardeningRecord, Long>>()
        val misses = mutableListOf<String>()
        db { store ->
            for (app in pending) {
                val channel = app.source?.token ?: ""
                val exact = if (app.versionCode > 0L) {
                    store.recordByKey(HardeningKey(channel, app.packageName, app.versionCode))
                } else {
                    null
                }
                val record = exact ?: store.latestRecordByChannelPackage(channel, app.packageName)
                    ?.takeIf { it.matchesVersion(app.versionCode, app.versionName) }
                if (record != null) {
                    found += record to app.versionCode
                } else {
                    misses += "$channel|${app.packageName}|${app.versionCode}|${app.versionName}"
                }
            }
        }
        if (misses.isNotEmpty()) {
            loadRecordMisses.update { it + misses }
        }
        if (found.isNotEmpty()) {
            updateCacheBatch(found)
        }
    }

    private fun updateCacheBatch(entries: List<Pair<HardeningRecord, Long>>) {
        val packages = entries.map { it.first.packageName }.toSet()
        loadRecordMisses.update { misses ->
            misses.filterNot { it.split('|').getOrNull(1) in packages }.toSet()
        }
        _records.update { current ->
            var next = current
            for ((record, aliasVersionCode) in entries) {
                next = next + (record.key to record)
                val recordSource = record.source
                if (record.versionCode > 0L && recordSource != null) {
                    next = next + (HardeningKey(recordSource.token, record.packageName, 0L) to record)
                }
                if (aliasVersionCode > 0L && aliasVersionCode != record.versionCode && recordSource != null) {
                    next = next + (HardeningKey(recordSource.token, record.packageName, aliasVersionCode) to record)
                }
            }
            trimCache(next)
        }
    }

    override fun ensureScanned(apps: List<MarketAppInfo>, category: HardeningCategory) {
        if (apps.isEmpty()) return
        scope.launch {
            settingsLoaded.await()
            val enabled = _settings.value.enabledChannels
            // 先批量回填标签（一次查库一次刷新），再入队扫描；
            // 逐个查会排在扫描写库的锁后面，标签几秒才显示
            loadRecordsBatch(apps)
            for (app in apps) {
                // 自动扫描只扫已启用渠道（默认全关）；手动/详情走 scanNow 不受此限
                if (app.source !in enabled) continue
                enqueueApp(app, category, priorityFor(category, detail = true), manual = false)
            }
        }
    }

    override fun scanNow(app: MarketAppInfo) {
        scope.launch {
            settingsLoaded.await()
            enqueueApp(app, HardeningCategory.APP, PRIORITY_MANUAL, manual = true)
        }
    }

    override fun ensureHistoricalScanned(versions: List<HistoricalVersion>) {
        if (versions.isEmpty()) return
        scope.launch {
            settingsLoaded.await()
            // 历史版本标签回填与渠道开关无关（同 ensureScanned）
            for (version in versions) {
                loadRecord(AppSource.WANDOUJIA, version.packageName, version.versionCode, version.versionName)
            }
            if (AppSource.WANDOUJIA !in _settings.value.enabledChannels) return@launch
            for (version in versions) {
                enqueueHistorical(
                    version,
                    priorityFor(HardeningCategory.APP, detail = true),
                    manual = false,
                )
            }
        }
    }

    override fun scanHistoricalNow(version: HistoricalVersion) {
        scope.launch {
            settingsLoaded.await()
            enqueueHistorical(version, PRIORITY_MANUAL, manual = true)
        }
    }

    override fun startAutoScan() {
        // 只生效一次：抢到锁后不释放，后续调用直接返回
        if (!autoScanOnce.tryLock()) return
        scope.launch {
            settingsLoaded.await()
            val current = _settings.value
            if (current.enabledChannels.isEmpty()) return@launch // 全关零请求
            val categories = when (current.priority) {
                HardeningScanPriority.APP_FIRST ->
                    listOf(HardeningCategory.APP, HardeningCategory.GAME)
                HardeningScanPriority.GAME_FIRST ->
                    listOf(HardeningCategory.GAME, HardeningCategory.APP)
            }
            // 全量枚举去重（渠道+包名）：同一应用出现在多个分类/关键词下只入队一次
            val seen = HashSet<Pair<AppSource, String>>()
            // 先枚举优先类全部渠道，再另一类（优先级设置语义）
            for (category in categories) {
                for (channel in AppSource.entries.filter { it in current.enabledChannels }) {
                    runCatching { enumerateChannel(channel, category, seen) }
                        .onFailure { error ->
                            if (error is CancellationException) throw error
                            debugLog("Hardening") { "auto scan enumerate $channel/$category failed: $error" }
                        }
                }
            }
        }
    }

    /**
     * 全量枚举一个渠道的一个大类，边拉边入队：
     * - 小米：全部应用/游戏子分类逐个分页；
     * - OPPO：categoryOptions 全部真实分类逐个分页；
     * - 华为/酷安：排行榜分页到底；TapTap：全部游戏榜分页（无应用目录，APP 类跳过）；
     * - 其余无原生分类渠道：分类关键词搜索分页枚举。
     * 单个分类/关键词失败只中断该流，不连累其它。
     */
    private suspend fun enumerateChannel(
        channel: AppSource,
        category: HardeningCategory,
        seen: MutableSet<Pair<AppSource, String>>,
    ) {
        val appCategory = when (category) {
            HardeningCategory.APP -> AppCategory.APPS
            HardeningCategory.GAME -> AppCategory.GAMES
        }
        val streams: List<suspend (Int) -> SearchPage> = when (channel) {
            AppSource.XIAOMI -> when (category) {
                HardeningCategory.APP -> AppSubCategory.entries.map { sub ->
                    { page: Int ->
                        marketSource.categoryApps(channel, appCategory, subCategory = sub, page = page)
                    }
                }
                HardeningCategory.GAME -> GameSubCategory.entries.map { sub ->
                    { page: Int ->
                        marketSource.categoryApps(channel, appCategory, gameSubCategory = sub, page = page)
                    }
                }
            }
            AppSource.OPPO -> {
                val options = runCatching { marketSource.categoryOptions(channel, appCategory) }
                    .onFailure { error ->
                        if (error is CancellationException) throw error
                        debugLog("Hardening") { "auto scan oppo options $category failed: $error" }
                    }.getOrDefault(emptyList())
                if (options.isEmpty()) {
                    listOf { page: Int -> marketSource.categoryApps(channel, appCategory, page = page) }
                } else {
                    options.map { option ->
                        { page: Int ->
                            marketSource.categoryApps(channel, appCategory, optionId = option.id, page = page)
                        }
                    }
                }
            }
            AppSource.HUAWEI, AppSource.COOLAPK -> listOf { page: Int ->
                marketSource.categoryApps(channel, appCategory, page = page)
            }
            AppSource.TAPTAP -> when (category) {
                HardeningCategory.GAME -> GameRanking.entries.map { ranking ->
                    { page: Int ->
                        marketSource.categoryApps(channel, appCategory, ranking = ranking, page = page)
                    }
                }
                HardeningCategory.APP -> emptyList() // TapTap 只有游戏目录
            }
            else -> {
                val keywords = when (category) {
                    HardeningCategory.APP -> AUTO_SCAN_APP_KEYWORDS
                    HardeningCategory.GAME -> AUTO_SCAN_GAME_KEYWORDS
                }
                keywords.map { keyword ->
                    { page: Int -> marketSource.search(channel, keyword, page) }
                }
            }
        }
        for (fetchPage in streams) {
            // 用户中途关掉该渠道就停，不再继续请求
            if (channel !in _settings.value.enabledChannels) return
            runCatching { enumerateStream(channel, category, seen, fetchPage) }
                .onFailure { error ->
                    if (error is CancellationException) throw error
                    debugLog("Hardening") { "auto scan stream $channel/$category failed: $error" }
                }
        }
    }

    /** 一条分页流拉到底：hasMore=false / 空页 / 重复页 / 页数上限任一命中即停。 */
    private suspend fun enumerateStream(
        channel: AppSource,
        category: HardeningCategory,
        seen: MutableSet<Pair<AppSource, String>>,
        fetchPage: suspend (Int) -> SearchPage,
    ) {
        var previousPageSignature: List<String>? = null
        for (page in 0 until config.autoScanMaxPages) {
            if (channel !in _settings.value.enabledChannels) return
            val result = fetchPage(page)
            if (result.items.isEmpty()) return
            val signature = result.items.map { it.packageName }
            if (signature == previousPageSignature) return // 源站忽略 page 参数重复返回
            previousPageSignature = signature
            for (app in result.items) {
                // 只收真正属于该渠道的应用（回退列表/搜索混排不串渠道）
                if (app.source != channel || app.packageName.isBlank()) continue
                if (!seen.add(channel to app.packageName)) continue
                awaitQueueCapacity(channel)
                enqueueApp(app, category, priorityFor(category, detail = false), manual = false)
            }
            if (!result.hasMore) return
        }
    }

    /**
     * 队列背压：pending 接近上限时等调度消化再继续入队，几千上万任务不被丢弃。
     * 渠道被关掉则放弃等待（上层流会随之停止）。
     */
    private suspend fun awaitQueueCapacity(channel: AppSource) {
        while (channel in _settings.value.enabledChannels &&
            db { it.pendingTaskCount() } >= config.maxPendingTasks
        ) {
            delay(config.autoScanBackpressurePollMs)
        }
    }

    override suspend fun scanInstalledAndSaved(
        onProgress: (done: Int, total: Int) -> Unit,
    ): Int {
        settingsLoaded.await()
        val installed = runCatching { installedPackages.installed() }
            .getOrDefault(emptyList())
            .filter { it.baseApkPath.isNotBlank() && it.packageName.isNotBlank() }
        val savedRecords = runCatching { savedScanner.scanSaved() }.getOrDefault(emptyList())
        val total = installed.size + savedRecords.size
        var done = 0
        var produced = 0

        // 已保存包记录先合并落库
        for (record in savedRecords) {
            writeRecordMerged(record)
            produced++
            onProgress(++done, total)
        }

        val semaphore = Semaphore(_settings.value.threadCount.coerceIn(1, 16))
        val progressLock = Mutex()
        coroutineScope {
            installed.map { pkg ->
                async(Dispatchers.Default) {
                    semaphore.withPermit {
                        val verdict = runCatching { localScanner.scanFile(pkg.baseApkPath) }
                            .getOrNull()
                        val hashes = runCatching {
                            withContext(Dispatchers.IO) { installedApkHash?.md5AndSha256(pkg.baseApkPath) }
                        }.getOrNull()
                        val now = clock()
                        val record = HardeningRecord(
                            packageName = pkg.packageName,
                            versionCode = pkg.versionCode,
                            versionName = pkg.versionName,
                            apkMd5 = hashes?.first.normalizedApkMd5(),
                            apkSha256 = hashes?.second.normalizedApkSha256(),
                            status = verdict?.status ?: HardeningStatus.UNKNOWN,
                            vendor = verdict?.vendor,
                            evidence = verdict?.evidence ?: listOf("local-unreadable"),
                            method = HardeningMethod.LOCAL,
                            source = null,
                            // 带上已装应用名称/图标快照，栏目里不再只显示包名+空白图标；
                            // 合并时非空值会补齐旧记录的空 name/icon
                            appName = pkg.displayName,
                            icon = "android-app-icon://${pkg.packageName}",
                            ruleVersion = HardeningDetector.RULE_VERSION,
                            scannedAt = now,
                            fakeCheckDone = verdict?.fakeCheckDone ?: false,
                        )
                        writeRecordMerged(record)
                        progressLock.withLock { onProgress(++done, total) }
                        1
                    }
                }
            }.awaitAll().sum()
        }.also { produced += it }
        refreshRecordCount()
        return produced
    }

    // ---- 导入导出 ----

    override suspend fun exportJson(onlyProtected: Boolean): String {
        val all = ArrayList<HardeningRecord>()
        var offset = 0L
        while (true) {
            val page = db { it.recordsPage(onlyProtected, EXPORT_PAGE_SIZE, offset) }
            if (page.isEmpty()) break
            all += page
            offset += page.size
            if (page.size < EXPORT_PAGE_SIZE) break
        }
        return HardeningJson.encodeExport(all, clock())
    }

    override suspend fun previewImport(json: String): HardeningImportPreview {
        // 格式非法在 decodeImport 整单抛 IllegalArgumentException；method 已封顶 IMPORTED
        val incoming = HardeningJson.decodeImport(json)
        val existing = HashMap<HardeningKey, HardeningRecord>()
        for (key in incoming.map { it.key }.distinct()) {
            db { it.recordByKey(key) }?.let { existing[key] = it }
        }
        return HardeningMerge.preview(existing, incoming)
    }

    override suspend fun applyImport(preview: HardeningImportPreview): Int {
        if (preview.merged.isEmpty()) return 0
        val now = clock()
        // 事务落库：坏一条整批回滚
        db { it.upsertRecords(preview.merged, now) }
        preview.merged.forEach { updateCache(it) }
        refreshRecordCount()
        return preview.merged.size
    }

    override suspend fun clearAll() {
        runningLock.withLock {
            runningJobs.values.forEach { it.cancel() }
            runningJobs.clear()
        }
        _scanning.value = emptySet()
        db { it.clearAll() }
        _records.value = emptyMap()
        loadRecordMisses.value = emptySet()
        _recordCount.value = 0L
        refreshQueueState()
    }

    // ---- 入队 ----

    /** 详情/列表触发（detail=true）优先级低于手动、高于启动自动扫描。 */
    private fun priorityFor(category: HardeningCategory, detail: Boolean): Long {
        val preferred = when (_settings.value.priority) {
            HardeningScanPriority.APP_FIRST -> category == HardeningCategory.APP
            HardeningScanPriority.GAME_FIRST -> category == HardeningCategory.GAME
        }
        return if (detail) {
            PRIORITY_DETAIL + if (preferred) PRIORITY_CATEGORY_BONUS else 0L
        } else {
            PRIORITY_AUTO + if (preferred) PRIORITY_AUTO_CATEGORY_BONUS else 0L
        }
    }

    private suspend fun enqueueApp(
        app: MarketAppInfo,
        category: HardeningCategory,
        priority: Long,
        manual: Boolean,
    ) {
        if (app.packageName.isBlank()) return
        // 小米等渠道分类列表 versionCode 恒为 0：先以 0 入队，执行时用
        // downloadMeta 解析真实 versionCode 再落库，不能直接丢弃。
        val key = HardeningKey(app.source.token, app.packageName, app.versionCode)
        if (!manual && app.versionCode > 0L && shouldSkip(key, app.apkSize)) return
        if (!manual && app.versionCode <= 0L) {
            // 未知版本任务刚完成/失败过则不重复解析，避免每次开列表都请求 meta
            val last = db { it.taskByKey(key) }
            if (last != null && last.state in setOf("done", "failed") &&
                clock() - last.updated_at < config.unresolvedRecheckMs
            ) return
        }
        enqueueTask(
            key = key,
            category = category,
            priority = priority,
            kind = KIND_APP,
            payload = HardeningTaskPayload.encodeApp(app),
            manual = manual,
        )
    }

    private suspend fun enqueueHistorical(
        version: HistoricalVersion,
        priority: Long,
        manual: Boolean,
    ) {
        if (version.packageName.isBlank() || version.versionCode <= 0L) return
        val key = HardeningKey(AppSource.WANDOUJIA.token, version.packageName, version.versionCode)
        if (!manual && shouldSkip(key, version.size)) return
        enqueueTask(
            key = key,
            category = HardeningCategory.APP,
            priority = priority,
            kind = KIND_HISTORICAL,
            payload = HardeningTaskPayload.encodeHistorical(version),
            manual = manual,
        )
    }

    /** 缓存键跳过：确定记录跳过、UNKNOWN 负缓存 TTL 内跳过、apkSize 变化不跳过。 */
    private suspend fun shouldSkip(key: HardeningKey, knownApkSize: Long): Boolean {
        val existing = _records.value[key] ?: db { it.recordByKey(key) } ?: return false
        updateCache(existing)
        if (knownApkSize > 0L && existing.apkSize > 0L && knownApkSize != existing.apkSize) {
            return false // 同渠道同版本换包，视为新包重扫
        }
        return when (existing.status) {
            HardeningStatus.UNKNOWN -> clock() - existing.scannedAt < config.negativeCacheTtlMs
            else -> true
        }
    }

    private suspend fun enqueueTask(
        key: HardeningKey,
        category: HardeningCategory,
        priority: Long,
        kind: String,
        payload: String,
        manual: Boolean,
    ) {
        val now = clock()
        val accepted = db { store ->
            // 有界背压：满了先丢低优先级自动任务；手动任务永远入队
            if (store.pendingTaskCount() >= config.maxPendingTasks) {
                store.deleteLowPriorityPending(
                    (config.maxPendingTasks / 10).coerceAtLeast(1).toLong(),
                    PRIORITY_AUTO + PRIORITY_AUTO_CATEGORY_BONUS,
                )
                if (!manual && priority <= PRIORITY_AUTO + PRIORITY_AUTO_CATEGORY_BONUS &&
                    store.pendingTaskCount() >= config.maxPendingTasks
                ) {
                    return@db false
                }
            }
            store.upsertTask(key, category.name, priority, kind, payload, manual, now)
            true
        }
        if (accepted) {
            wakeup.trySend(Unit)
            refreshQueueState()
        }
    }

    // ---- 调度 ----

    private suspend fun schedulerLoop() {
        while (true) {
            try {
                dispatch()
            } catch (error: Throwable) {
                if (error is CancellationException) throw error
                debugLog("Hardening") { "scheduler dispatch failed: $error" }
            }
            // 有新任务/设置变化立即醒；否则轮询等重试到期
            withTimeoutOrNull(config.schedulerPollMs) { wakeup.receive() }
        }
    }

    private suspend fun dispatch() {
        while (true) {
            val limit = _settings.value.threadCount.coerceIn(1, 16)
            val runningCount = runningLock.withLock { runningJobs.size }
            if (runningCount >= limit) return
            val now = clock()
            val candidates = db { it.pendingCandidates(now, CANDIDATE_WINDOW) }
            if (candidates.isEmpty()) return
            var task: Scan_task? = null
            for (candidate in candidates) {
                if (isEligible(candidate, now)) {
                    task = candidate
                    break
                }
            }
            if (task == null) return
            val key = HardeningKey(task.channel, task.package_name, task.version_code)
            val alreadyRunning = runningLock.withLock { key in runningJobs }
            if (alreadyRunning) {
                // 同键任务已在跑（重复入队合并后的残留），延后避免忙转
                db { it.deferTask(task.id, now + config.schedulerPollMs, now) }
                continue
            }
            val claimed = db { it.markTaskRunning(task.id, now) }
            if (!claimed) continue
            val job = scope.launch {
                try {
                    executeTask(task)
                } finally {
                    runningLock.withLock { runningJobs.remove(key) }
                    _scanning.update { it - key }
                    refreshQueueState()
                    wakeup.trySend(Unit)
                }
            }
            runningLock.withLock { runningJobs[key] = job }
            _scanning.update { it + key }
            refreshQueueState()
        }
    }

    private suspend fun isEligible(task: Scan_task, now: Long): Boolean {
        if (task.manual != 0L) return true // 手动绕过暂停、渠道熔断与 Wi-Fi 限制
        if (_settings.value.paused) return false // 暂停：不领取新任务，在途任务跑完当前一个
        val pausedUntil = circuitLock.withLock { circuits[task.channel]?.pausedUntil ?: 0L }
        if (now < pausedUntil) return false
        if (_settings.value.wifiOnly && !networkState.isWifi()) return false
        return true
    }

    private suspend fun executeTask(task: Scan_task) {
        val key = HardeningKey(task.channel, task.package_name, task.version_code)
        val manual = task.manual != 0L
        // 还原扫描对象与展示快照
        val app = if (task.kind == KIND_HISTORICAL) null
        else HardeningTaskPayload.decodeApp(task.payload)
        val historical = if (task.kind == KIND_HISTORICAL) {
            HardeningTaskPayload.decodeHistorical(task.payload)
        } else {
            null
        }
        if (app == null && historical == null) {
            db { it.markTaskFailed(task.id, "${HardeningFailureKind.PARSE}: payload 损坏", clock()) }
            incrementFailed()
            return
        }
        val source = AppSource.fromToken(task.channel)
        val knownSize = app?.apkSize ?: historical?.size ?: 0L
        val existing = db { it.recordByKey(key) }
        // 入队后到执行前可能已被别的路径扫完，再查一次跳过
        if (!manual && existing != null && !sizeChanged(existing, knownSize)) {
            val skip = when (existing.status) {
                HardeningStatus.UNKNOWN ->
                    clock() - existing.scannedAt < config.negativeCacheTtlMs
                else -> true
            }
            if (skip) {
                updateCache(existing)
                db { it.markTaskDone(task.id, clock()) }
                incrementDone()
                return
            }
        }
        val sizeNote = if (existing != null && sizeChanged(existing, knownSize)) {
            "apk-size-changed:${existing.apkSize}->$knownSize"
        } else {
            null
        }
        var resolvedVersionCode = task.version_code
        try {
            val meta = try {
                if (historical != null) {
                    wandoujia.historicalDownloadMeta(historical)
                } else {
                    marketSource.downloadMeta(source ?: app!!.source, app!!)
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                throw HardeningScanException(
                    HardeningFailureKind.SOURCE_META,
                    error.message ?: "downloadMeta 失败",
                    error,
                )
            }
            // 入队时 versionCode 未知（0）：以 downloadMeta 的真实版本为准落库
            if (meta.versionCode > 0L) resolvedVersionCode = meta.versionCode
            if (!manual && resolvedVersionCode != task.version_code) {
                val resolvedKey = HardeningKey(task.channel, task.package_name, resolvedVersionCode)
                val resolvedExisting = db { it.recordByKey(resolvedKey) }
                if (resolvedExisting != null && !sizeChanged(resolvedExisting, meta.size)) {
                    val skip = when (resolvedExisting.status) {
                        HardeningStatus.UNKNOWN ->
                            clock() - resolvedExisting.scannedAt < config.negativeCacheTtlMs
                        else -> true
                    }
                    if (skip) {
                        updateCache(resolvedExisting)
                        db { it.markTaskDone(task.id, clock()) }
                        incrementDone()
                        return
                    }
                }
            }
            val scan = remoteScanner.scan(meta)
            val now = clock()
            val record = HardeningRecord(
                packageName = task.package_name,
                versionCode = resolvedVersionCode,
                versionName = app?.versionName?.takeIf { it.isNotBlank() }
                    ?: historical?.versionName ?: meta.versionName,
                apkSize = scan.apkSize.takeIf { it > 0L } ?: knownSize,
                status = scan.verdict.status,
                vendor = scan.verdict.vendor,
                evidence = scan.verdict.evidence + listOfNotNull(sizeNote),
                method = HardeningMethod.REMOTE_RANGE,
                source = source,
                appName = app?.displayName ?: historical?.displayName ?: meta.displayName,
                icon = app?.icon ?: historical?.icon ?: meta.icon,
                ruleVersion = HardeningDetector.RULE_VERSION,
                scannedAt = now,
                fakeCheckDone = scan.verdict.fakeCheckDone,
                apkMd5 = basePartHash(meta).normalizedApkMd5(),
                apkSha256 = basePartHash(meta).normalizedApkSha256(),
                appId = realAppId(source, task.package_name, app?.appId)
                    ?: realAppId(source, task.package_name, historical?.appId)
                    ?: realAppId(source, task.package_name, meta.appId) ?: 0L,
                openLink = app?.openLink?.takeIf { it.isNotBlank() }
                    ?: historical?.downloadUrl ?: "",
            )
            writeRecordMerged(record)
            db { it.markTaskDone(task.id, clock()) }
            circuitLock.withLock { circuits.remove(task.channel) }
            incrementDone()
            refreshRecordCount()
        } catch (error: CancellationException) {
            // 被取消（清空等）：任务回 pending，下次调度/重启继续
            runCatching { db { it.deferTask(task.id, clock(), clock()) } }
            throw error
        } catch (error: HardeningScanException) {
            handleFailure(task, error, app, historical, source, knownSize, sizeNote, resolvedVersionCode)
        } catch (error: Throwable) {
            handleFailure(
                task,
                HardeningScanException(
                    HardeningFailureKind.NETWORK,
                    error.message ?: "扫描失败",
                    error,
                ),
                app, historical, source, knownSize, sizeNote, resolvedVersionCode,
            )
        }
    }

    private suspend fun handleFailure(
        task: Scan_task,
        error: HardeningScanException,
        app: MarketAppInfo?,
        historical: HistoricalVersion?,
        source: AppSource?,
        knownSize: Long,
        sizeNote: String?,
        resolvedVersionCode: Long = task.version_code,
    ) {
        val now = clock()
        recordCircuitFailure(task.channel, now)
        val attempts = task.attempts + 1
        val retryable = error.kind == HardeningFailureKind.NETWORK ||
            error.kind == HardeningFailureKind.SOURCE_META ||
            error.kind == HardeningFailureKind.RATE_LIMITED
        val reason = "${error.kind}: ${error.message}"
        if (retryable && attempts < config.maxAttempts) {
            val backoff = config.retryBaseDelayMs * (1L shl (attempts - 1).toInt().coerceIn(0, 6)) *
                if (error.kind == HardeningFailureKind.RATE_LIMITED) 4L else 1L
            db { it.markTaskRetry(task.id, attempts, now + backoff, reason, now) }
            return
        }
        // 最终失败落 UNKNOWN（负缓存），绝不冒充未加固；合并时不覆盖已有确定结论。
        // versionCode 仍未知（meta 都没拿到）时不落假版本记录，任务 failed 即可。
        if (resolvedVersionCode <= 0L) {
            db { it.markTaskFailed(task.id, reason, clock()) }
            incrementFailed()
            refreshRecordCount()
            return
        }
        val record = HardeningRecord(
            packageName = task.package_name,
            versionCode = resolvedVersionCode,
            versionName = app?.versionName ?: historical?.versionName ?: "",
            apkSize = knownSize,
            status = HardeningStatus.UNKNOWN,
            evidence = listOf("scan-failed:$reason") + listOfNotNull(sizeNote),
            method = HardeningMethod.REMOTE_RANGE,
            source = source,
            appName = app?.displayName ?: historical?.displayName ?: "",
            icon = app?.icon ?: historical?.icon ?: "",
            ruleVersion = HardeningDetector.RULE_VERSION,
            scannedAt = now,
            appId = realAppId(source, task.package_name, app?.appId)
                ?: realAppId(source, task.package_name, historical?.appId) ?: 0L,
            openLink = app?.openLink?.takeIf { it.isNotBlank() }
                ?: historical?.downloadUrl ?: "",
        )
        writeRecordMerged(record)
        db { it.markTaskFailed(task.id, reason, clock()) }
        incrementFailed()
        refreshRecordCount()
    }

    private suspend fun recordCircuitFailure(channel: String, now: Long) {
        circuitLock.withLock { recordCircuitFailureLocked(channel, now) }
    }

    private fun recordCircuitFailureLocked(channel: String, now: Long) {
        val circuit = circuits.getOrPut(channel) { Circuit() }
        circuit.consecutiveFailures++
        if (circuit.consecutiveFailures >= config.circuitFailureThreshold) {
            val exponent = (circuit.consecutiveFailures - config.circuitFailureThreshold)
                .coerceIn(0, 5)
            circuit.pausedUntil = now + config.circuitBasePauseMs * (1L shl exponent)
            debugLog("Hardening") {
                "channel $channel circuit open until ${circuit.pausedUntil} " +
                    "failures=${circuit.consecutiveFailures}"
            }
        }
    }

    private suspend fun incrementDone() = counterLock.withLock { doneThisSession++ }

    private suspend fun incrementFailed() = counterLock.withLock { failedThisSession++ }

    private fun sizeChanged(existing: HardeningRecord, knownSize: Long): Boolean =
        knownSize > 0L && existing.apkSize > 0L && knownSize != existing.apkSize

    // ---- 落库/缓存辅助 ----

    /** 合并后落库（本地 > 远程 > 导入、UNKNOWN 不覆盖确定结论），返回胜者。 */
    private suspend fun writeRecordMerged(incoming: HardeningRecord): HardeningRecord {
        val now = clock()
        val winner = db { store ->
            val existing = store.recordByKey(incoming.key)
            val merged = HardeningMerge.merge(existing, incoming)
            store.upsertRecord(merged, now)
            merged
        }
        updateCache(winner)
        return winner
    }

    private fun updateCache(record: HardeningRecord, aliasVersionCode: Long = 0L) {
        // 新记录进缓存后，同包的 loadRecord 负缓存作废，下次可再查
        loadRecordMisses.update { misses ->
            misses.filterNot { it.split('|').getOrNull(1) == record.packageName }.toSet()
        }
        _records.update { current ->
            var next = current + (record.key to record)
            // versionCode 未知的列表项（0）靠别名键命中标签
            val recordSource = record.source
            if (record.versionCode > 0L && recordSource != null) {
                next = next + (HardeningKey(recordSource.token, record.packageName, 0L) to record)
            }
            // loadRecord 按 versionName 回退命中时，请求的 versionCode 也挂别名键
            if (aliasVersionCode > 0L && aliasVersionCode != record.versionCode && recordSource != null) {
                next = next + (HardeningKey(recordSource.token, record.packageName, aliasVersionCode) to record)
            }
            trimCache(next)
        }
    }

    private suspend fun refreshRecordCount() {
        runCatching { _recordCount.value = db { it.countRecords() } }
    }

    private suspend fun refreshQueueState() {
        runCatching {
            val counts = db { it.taskStateCounts() }
            _queueState.value = HardeningQueueState(
                pending = (counts["pending"] ?: 0L).toInt(),
                running = (counts["running"] ?: 0L).toInt(),
                doneThisSession = doneThisSession,
                failedThisSession = failedThisSession,
            )
        }
    }

    /** 所有库操作串行 + 切 Default，避免 JDBC/Android driver 并发与主线程阻塞。 */

    /**
     * 缓存超上限裁剪：按 scannedAt 留最近的，并重建 vc=0 别名键。
     * 只 associateBy 精确键会把别名键全丢，列表标签随即消失
     * （后台扫描加记录触发裁剪时最明显）。
     */
    private fun trimCache(cache: Map<HardeningKey, HardeningRecord>): Map<HardeningKey, HardeningRecord> {
        if (cache.size <= CACHE_MAX) return cache
        val kept = cache.values.distinctBy { it.key }
            .sortedByDescending { it.scannedAt }
            .take(CACHE_TRIM_TO)
        return buildMap {
            for (record in kept) {
                put(record.key, record)
                val recordSource = record.source
                if (record.versionCode > 0L && recordSource != null) {
                    val alias = HardeningKey(recordSource.token, record.packageName, 0L)
                    if (alias !in this) put(alias, record)
                }
            }
        }
    }

    private suspend fun <T> db(block: (HardeningDatabaseStore) -> T): T =
        dbMutex.withLock { withContext(Dispatchers.Default) { block(store) } }

    private companion object {
        const val KIND_APP = "APP"
        const val KIND_HISTORICAL = "HISTORICAL"
        const val PRIORITY_MANUAL = 100L
        const val PRIORITY_DETAIL = 60L
        const val PRIORITY_CATEGORY_BONUS = 5L
        const val PRIORITY_AUTO = 20L
        const val PRIORITY_AUTO_CATEGORY_BONUS = 10L
        const val CANDIDATE_WINDOW = 50L
        const val EXPORT_PAGE_SIZE = 500L
        const val CACHE_MAX = 2_000
        const val CACHE_TRIM_TO = 1_500
        const val FINISHED_TASK_RETENTION_MS = 7L * 24 * 60 * 60 * 1000

        /** 无原生分类渠道的应用类枚举关键词。 */
        val AUTO_SCAN_APP_KEYWORDS = listOf(
            "工具", "影音", "社交", "办公", "教育", "购物", "运动",
            "生活", "出行", "金融", "阅读", "摄影", "健康", "新闻",
        )

        /** 无原生分类渠道的游戏类枚举关键词。 */
        val AUTO_SCAN_GAME_KEYWORDS = listOf(
            "游戏", "手游", "休闲游戏", "策略游戏", "角色扮演", "动作游戏", "棋牌", "竞速",
        )

        val ChannelsKey = StringPreferenceKey("hardening", "enabled_channels")
        val PriorityKey = StringPreferenceKey("hardening", "scan_priority")
        val ThreadCountKey = StringPreferenceKey("hardening", "thread_count")
        val WifiOnlyKey = BooleanPreferenceKey("hardening", "wifi_only", default = false)
        val PausedKey = BooleanPreferenceKey("hardening", "scan_paused", default = false)
        /** base 包 hash（分流填 md5/sha256 用）。 */
        fun basePartHash(meta: top.app.market.domain.model.download.DownloadMeta): String? =
            meta.parts.firstOrNull { it.type == "base" }?.hash
                ?: meta.parts.firstOrNull()?.hash

        /**
         * 真实渠道 appId 才落库：F-Droid/Google Play 用 packageName.hashCode() 占位、
         * 酷安/应用宝解析失败 hashCode 兜底、vivo 合成 ID（>=9e9）都不是真实 ID，填 0
         * 避免详情按假 ID 打开。负数/0 一律不填。
         */
        fun realAppId(source: AppSource?, packageName: String, appId: Long?): Long? {
            if (appId == null || appId <= 0L) return null
            return when (source) {
                AppSource.FDROID, AppSource.GOOGLE_PLAY -> null
                AppSource.COOLAPK, AppSource.TENCENT ->
                    appId.takeIf { it != packageName.hashCode().toLong() }
                AppSource.VIVO -> appId.takeIf { it < 9_000_000_000L }
                else -> appId
            }
        }
    }
}
