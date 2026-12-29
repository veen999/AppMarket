package top.app.market.viewmodel

import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import top.app.market.domain.model.download.DownloadState
import top.app.market.domain.model.market.AppComments
import top.app.market.domain.model.market.AppDetail
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.MarketAppInfo
import top.app.market.domain.model.market.isDownloadBlocked
import top.app.market.domain.model.market.isReservation
import top.app.market.domain.hardening.HardeningKey
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.repository.DownloadRepository
import top.app.market.domain.repository.HardeningRepository
import top.app.market.domain.repository.MarketRepository
import top.app.market.domain.repository.MarketSourceRepository
import top.app.market.domain.repository.PackageRepository
import top.app.market.domain.repository.UpdatePreferencesRepository
import top.app.market.platform.UiPlatform
import top.app.market.ui.model.AppActionKind
import top.app.market.ui.model.actionKind
import top.app.market.ui.navigation.AppDetailPreloadManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import org.jetbrains.compose.resources.getString
import top.app.market.resources.Res
import top.app.market.resources.direct_link_copied
import top.app.market.resources.direct_link_failed
import top.app.market.resources.direct_link_needs_sign

const val APP_NOT_LISTED_MESSAGE = "应用商店尚未收录此应用"

@Immutable
data class AppDetailUiState(
    val loading: Boolean = true,
    val errorMessage: String = "",
    val detail: AppDetail? = null,
    /** Primary action for [detail]; derived from the app's resolved installed version (no I/O). */
    val actionKind: AppActionKind? = null,
    /** True while [detail] is constructed from list-row preview data waiting on full network details. */
    val isPlaceholder: Boolean = false,
)

class AppDetailViewModel(
    private val sources: MarketSourceRepository,
    private val packages: PackageRepository,
    private val downloads: DownloadRepository,
    private val prefs: UpdatePreferencesRepository,
    private val uiPlatform: UiPlatform,
    private val preloadManager: AppDetailPreloadManager,
    // 可空默认：单测可不传；正式装配由 data 组注册后 Koin 注入
    private val hardening: HardeningRepository? = null,
) : ViewModel() {

    private val _uiState = MutableStateFlow(AppDetailUiState())
    val uiState: StateFlow<AppDetailUiState> = _uiState.asStateFlow()

    val downloadStates: StateFlow<Map<String, DownloadState>> = downloads.states

    /** 加固记录缓存与扫描中集合（详情加固行读这里）。 */
    val hardeningRecords: StateFlow<Map<HardeningKey, HardeningRecord>> =
        hardening?.records ?: MutableStateFlow(emptyMap())
    val hardeningScanning: StateFlow<Set<HardeningKey>> =
        hardening?.scanning ?: MutableStateFlow(emptySet())

    /**
     * 按当前详情应用的缓存键（渠道+包名+versionCode）取记录，并校验字段一致防串行：
     * 详情已切换到别的包/版本时旧记录一律不返回。
     */
    fun hardeningRecordFor(app: MarketAppInfo): HardeningRecord? {
        val current = _uiState.value.detail?.app ?: return null
        if (current.packageName != app.packageName ||
            current.versionCode != app.versionCode ||
            current.source != app.source
        ) {
            return null
        }
        val record = hardening?.recordFor(app.source, app.packageName, app.versionCode)
            ?: return null
        // 防串行：包名/渠道必须一致；versionCode 可不一致（扫描靠 downloadMeta
        // 解析真实 vc、详情 vc 可能为 0 或不同），此时要求 versionName 相同，
        // 版本全未知时才接受最近一条，避免旧版本结论套到新版本。
        return record.takeIf {
            it.packageName == app.packageName &&
                it.source == app.source &&
                (it.versionCode == app.versionCode ||
                    (app.versionName.isNotBlank() && it.versionName == app.versionName) ||
                    (app.versionCode <= 0L && app.versionName.isBlank()))
        }
    }

    /**
     * 详情就绪后把加固记录从 DB 载入缓存（缓存只装最近窗口，旧记录不在缓存
     * 时详情会误报未识别）。载入的记录按自身键进缓存，[hardeningRecordFor]
     * 再校验与当前详情一致才展示，详情已切换也不会串行。
     */
    private fun loadHardeningRecord(app: MarketAppInfo) {
        val repository = hardening ?: return
        viewModelScope.launch {
            runCatchingCancellable {
                repository.loadRecord(app.source, app.packageName, app.versionCode, app.versionName)
            }
        }
    }

    fun isHardeningScanning(app: MarketAppInfo): Boolean =
        HardeningKey(app.source.token, app.packageName, app.versionCode) in hardeningScanning.value

    /** 详情「立即识别」：强制扫当前详情应用（防串行：与当前详情不一致直接忽略）。 */
    fun scanHardeningNow(app: MarketAppInfo) {
        val current = _uiState.value.detail?.app ?: return
        if (current.packageName != app.packageName ||
            current.versionCode != app.versionCode ||
            current.source != app.source
        ) {
            return
        }
        hardening?.scanNow(app)
    }

    private var copyLinkJob: Job? = null

    /**
     * 详情菜单「复制直链」：downloadMeta 解析真实 APK 直链后复制。
     * 分包时复制 base 包（meta.url）；解析失败原样 toast 原因，不拿商店/元数据链接冒充。
     */
    fun copyDirectLink(app: MarketAppInfo) {
        if (copyLinkJob?.isActive == true) return
        copyLinkJob = viewModelScope.launch {
            try {
                val meta = sources.downloadMeta(app.source, app)
                val rawUrl = meta.url.takeIf { it.startsWith("http", ignoreCase = true) }
                    ?: meta.parts.firstOrNull { it.url.startsWith("http", ignoreCase = true) }?.url
                val url = rawUrl?.let(::directLinkForCopy)
                if (rawUrl != null && needsSignedHeaders(meta.requestHeaders)) {
                    // 地址本身不带签名、靠请求头签名（如 OPPO 非元数据兜底）：复制出去打不开，明确告知不冒充直链
                    uiPlatform.showToast(getString(Res.string.direct_link_needs_sign))
                } else if (url.isNullOrBlank()) {
                    uiPlatform.showToast(getString(Res.string.direct_link_failed))
                } else if (uiPlatform.copyToClipboard(url)) {
                    uiPlatform.showToast(getString(Res.string.direct_link_copied))
                } else {
                    uiPlatform.showToast(getString(Res.string.direct_link_failed))
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                uiPlatform.showToast(error.message ?: getString(Res.string.direct_link_failed))
            }
        }
    }

    // Detail-page sections gated by user preference (all default off).
    val showComments: StateFlow<Boolean> = prefs.showAppComments
    val showSameDeveloper: StateFlow<Boolean> = prefs.showSameDeveloper
    val showPromotions: StateFlow<Boolean> = prefs.showPromotions

    // in-flight 去重靠 job 而非布尔标记：失败后必须允许重新加载，否则错误态永久卡死
    private var loadJob: Job? = null
    private val pendingDownloads = mutableSetOf<String>()

    init {
        viewModelScope.launch {
            packages.changes.collect { change ->
                refreshInstalledState(change)
            }
        }
    }

    fun load(
        appId: Long,
        packageName: String,
        externalQuery: String? = null,
        source: AppSource = AppSource.XIAOMI,
        displayName: String? = null,
    ) {
        if (loadJob?.isActive == true) return
        if (_uiState.value.detail != null && !_uiState.value.isPlaceholder) return

        val prefetched = preloadManager.getPrefetched(source, packageName, appId)
        if (prefetched != null) {
            _uiState.update {
                it.copy(
                    loading = false,
                    errorMessage = "",
                    detail = prefetched,
                    actionKind = prefetched.app.actionKind(),
                    isPlaceholder = false,
                )
            }
            loadHardeningRecord(prefetched.app)
            loadJob = viewModelScope.launch {
                val resolved = runCatchingCancellable { prefetched.withInstalledState() }.getOrDefault(prefetched)
                _uiState.update { state ->
                    state.copy(
                        detail = resolved,
                        actionKind = resolved.app.actionKind(),
                        isPlaceholder = false,
                    )
                }
                loadOptionalSections(source, resolved)
            }
            return
        }

        val preview = preloadManager.peekPreview(source, packageName, appId)
        if (_uiState.value.detail == null && preview != null) {
            _uiState.update {
                it.copy(
                    loading = true,
                    errorMessage = "",
                    detail = preview.asPlaceholderDetail(),
                    actionKind = preview.actionKind(),
                    isPlaceholder = true,
                )
            }
            loadHardeningRecord(preview)
        } else if (_uiState.value.detail == null) {
            _uiState.update { it.copy(loading = true, errorMessage = "", isPlaceholder = false) }
        }

        loadJob = viewModelScope.launch {
            try {
                val detail = sources.appDetail(source, appId, packageName, externalQuery, displayName)
                    .withInstalledState()
                preloadManager.putDetail(detail)
                _uiState.update {
                    it.copy(
                        loading = false,
                        errorMessage = "",
                        detail = detail,
                        actionKind = detail.app.actionKind(),
                        isPlaceholder = false,
                    )
                }
                loadHardeningRecord(detail.app)
                loadOptionalSections(source, detail)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                val hasPlaceholder = _uiState.value.isPlaceholder && _uiState.value.detail != null
                if (hasPlaceholder) {
                    _uiState.update { it.copy(loading = false) }
                    uiPlatform.showToast(error.message ?: APP_NOT_LISTED_MESSAGE)
                } else {
                    _uiState.update {
                        it.copy(
                            loading = false,
                            errorMessage = error.message ?: APP_NOT_LISTED_MESSAGE,
                            isPlaceholder = false,
                        )
                    }
                }
            }
        }
    }

    private fun MarketAppInfo.asPlaceholderDetail(): AppDetail = AppDetail(
        app = this,
        brief = "",
        introduction = "",
        changeLog = changeLog,
        category = category,
        ageClassification = "",
        downloadCount = downloadCount,
        registrationNum = "",
        updateTime = 0L,
        privacyUrl = "",
        screenshots = emptyList(),
        comments = emptyList(),
        sameDeveloperApps = emptyList(),
        promotions = emptyList(),
    )

    private fun loadOptionalSections(source: AppSource, detail: AppDetail) {
        viewModelScope.launch {
            prefs.initialized.first { it }
            supervisorScope {
                if (prefs.showAppComments.value) launch {
                    runCatchingCancellable { sources.appComments(source, detail.app) }
                        .onSuccess { comments ->
                            updateCurrentDetail(detail) {
                                it.copy(
                                    comments = comments.items,
                                    commentCount = maxOf(it.commentCount, comments.totalCount),
                                )
                            }
                        }
                }
                if (prefs.showSameDeveloper.value) launch {
                    runCatchingCancellable { sources.sameDeveloperApps(source, detail.app) }
                        .onSuccess { apps -> updateCurrentDetail(detail) { it.copy(sameDeveloperApps = apps) } }
                }
            }
        }
    }

    /** 匿名第三方商店不认识本机，已安装版本得自己补，否则已装应用会显示成「安装」。 */
    private suspend fun AppDetail.withInstalledState(): AppDetail {
        val name = app.packageName
        val installedVersionCode = packages.installedVersionCodes(listOf(name))[name] ?: 0L
        if (installedVersionCode <= 0L) return this
        return copy(
            app = app.copy(
                installedVersionCode = installedVersionCode,
                installedVersionName = packages.installedVersionName(name).orEmpty(),
            )
        )
    }

    private fun updateCurrentDetail(expected: AppDetail, transform: (AppDetail) -> AppDetail) {
        _uiState.update { state ->
            val current = state.detail
            if (current == null ||
                current.app.appId != expected.app.appId ||
                current.app.packageName != expected.app.packageName
            ) {
                state
            } else {
                state.copy(detail = transform(current))
            }
        }
    }

    private fun refreshInstalledState(change: top.app.market.domain.model.installed.PackageChange) {
        val packageName = change.packageName
        val current = _uiState.value.detail ?: return
        if (current.app.packageName != packageName) return
        _uiState.update { state ->
            val detail = state.detail
            if (detail?.app?.packageName != packageName) {
                state
            } else {
                val app = detail.app.copy(
                    installedVersionCode = change.installedVersionCode ?: 0L,
                    installedVersionName = change.installedVersionName,
                )
                state.copy(
                    detail = detail.copy(app = app),
                    actionKind = app.actionKind(),
                )
            }
        }
    }

    fun install(app: MarketAppInfo) {
        if (app.isReservation() || app.isDownloadBlocked()) return
        if (!pendingDownloads.add(app.packageName)) return
        viewModelScope.launch {
            try {
                runCatchingCancellable { downloadMeta(app, app.actionKind() == AppActionKind.UPDATE) }
                    .onSuccess { downloads.start(it) }
                    .onFailure { uiPlatform.showToast(it.message ?: "Download failed") }
            } finally {
                pendingDownloads.remove(app.packageName)
            }
        }
    }

    fun redownload(app: MarketAppInfo) {
        if (app.isDownloadBlocked()) return
        if (!pendingDownloads.add(app.packageName)) return
        viewModelScope.launch {
            try {
                runCatchingCancellable { downloadMeta(app, update = false) }
                    .onSuccess { downloads.start(it, installAfterDownload = false) }
                    .onFailure { uiPlatform.showToast(it.message ?: "Download failed") }
            } finally {
                pendingDownloads.remove(app.packageName)
            }
        }
    }

    private suspend fun downloadMeta(app: MarketAppInfo, update: Boolean) =
        if (update) sources.downloadUpdateMeta(app.source, app)
        else sources.downloadMeta(app.source, app, app.displayName)

    fun openApp(app: MarketAppInfo) {
        // OPPO/三星/华为的 openLink 只是商店深链回退，不是已安装应用的启动目标
        val opened = if (app.source.capabilities.prefersOpenLinkLaunch) {
            packages.openLink(app.openLink) || packages.openApp(app.packageName)
        } else {
            packages.openApp(app.packageName) || packages.openLink(app.openLink)
        }
        if (!opened) {
            uiPlatform.showToast(app.packageName)
        }
    }

    fun installDownloaded(packageName: String) = downloads.install(packageName)
    fun cancelDownload(packageName: String) = downloads.cancel(packageName)
    fun clearDownload(packageName: String) = downloads.clear(packageName)
}

internal suspend fun loadRequestedDetail(
    market: MarketRepository,
    appId: Long,
    packageName: String,
    externalQuery: String?,
): AppDetail {
    val detail = market.appDetail(appId.coerceAtLeast(0L), packageName, externalQuery)
    if (detail.app.appId <= 0L || detail.app.packageName.isBlank()) {
        error(APP_NOT_LISTED_MESSAGE)
    }
    return detail
}

internal suspend fun loadOptionalDetailSections(
    market: MarketRepository,
    detail: AppDetail,
    loadComments: Boolean,
    loadSameDeveloper: Boolean,
    onCommentsLoaded: (AppComments) -> Unit,
    onSameDeveloperLoaded: (List<MarketAppInfo>) -> Unit,
) = supervisorScope {
    if (loadComments) {
        launch {
            loadOptionalSection(
                request = { market.appComments(detail.app.appId, detail.app.versionCode) },
                onLoaded = onCommentsLoaded,
            )
        }
    }
    if (loadSameDeveloper) {
        launch {
            loadOptionalSection(
                request = { market.sameDeveloperApps(detail.app.appId) },
                onLoaded = onSameDeveloperLoaded,
            )
        }
    }
}

private suspend fun <T> loadOptionalSection(
    request: suspend () -> T,
    onLoaded: (T) -> Unit,
) {
    try {
        onLoaded(request())
    } catch (error: CancellationException) {
        throw error
    } catch (_: Throwable) {
        // Optional sections must never hold back or replace the basic detail content.
    }
}

/** 复制直链前处理：小米加速域名部分网络不可达，换同路径通用域名（实测无头可下）。 */
internal fun directLinkForCopy(url: String): String =
    url.replace(
        "https://pfga-accelerate.market.xiaomi.com/",
        "https://fgb0.market.xiaomi.com/",
        ignoreCase = true,
    )

/** 下载靠签名请求头而非 URL 自带签名时，复制出去的地址无法直接打开。 */
internal fun needsSignedHeaders(headers: Map<String, String>): Boolean =
    headers.keys.any { it.lowercase() in setOf("sign", "sg", "authorization") }
