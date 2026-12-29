package top.app.market.ui.screen

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.MarketAppInfo
import top.app.market.platform.installedAppIconUri
import top.app.market.resources.Res
import top.app.market.resources.app_detail
import top.app.market.resources.hardening_clear
import top.app.market.resources.hardening_empty_summary
import top.app.market.resources.hardening_empty_title
import top.app.market.resources.hardening_export
import top.app.market.resources.hardening_filter_all_sources
import top.app.market.resources.hardening_filter_all_vendors
import top.app.market.resources.hardening_filter_fake
import top.app.market.resources.hardening_filter_none
import top.app.market.resources.hardening_filter_protected
import top.app.market.resources.hardening_filter_unknown
import top.app.market.resources.hardening_import
import top.app.market.resources.hardening_menu_scan_installed
import top.app.market.resources.hardening_no_results
import top.app.market.resources.hardening_scan_installed_running
import top.app.market.resources.hardening_search_hint
import top.app.market.resources.hardening_source_local
import top.app.market.resources.hardening_stats_identified
import top.app.market.resources.hardening_stats_protected
import top.app.market.resources.hardening_stats_vendors
import top.app.market.resources.nav_hardening
import top.app.market.resources.hardening_pause
import top.app.market.resources.hardening_resume
import top.app.market.resources.hardening_paused
import top.app.market.ui.component.AppRow
import top.app.market.ui.component.CouiVerticalScrollBar
import top.app.market.ui.component.HardeningActionsDialogs
import top.app.market.ui.component.LoadingBox
import top.app.market.ui.component.MainTabScaffold
import top.app.market.ui.component.MarketEmptyState
import top.app.market.ui.component.PageHorizontalPadding
import top.app.market.ui.component.PageVerticalPadding
import top.app.market.ui.component.hardeningQueueText
import top.app.market.ui.component.rememberHardeningActions
import top.app.market.ui.model.AppActionKind
import top.app.market.ui.util.appSourceLabel
import top.app.market.viewmodel.HardeningViewModel
import kotlinx.coroutines.flow.distinctUntilChanged
import org.jetbrains.compose.resources.stringResource
import io.github.suqi8.coui.kmp.basic.Card
import io.github.suqi8.coui.kmp.basic.Chip
import io.github.suqi8.coui.kmp.basic.DropdownImpl
import io.github.suqi8.coui.kmp.basic.Icon
import io.github.suqi8.coui.kmp.basic.ListPopupColumn
import io.github.suqi8.coui.kmp.basic.PopupPositionProvider
import io.github.suqi8.coui.kmp.basic.Text
import io.github.suqi8.coui.kmp.basic.TextField
import io.github.suqi8.coui.kmp.icon.COUIIcons
import io.github.suqi8.coui.kmp.icon.extended.More
import io.github.suqi8.coui.kmp.overlay.OverlayListPopup
import io.github.suqi8.coui.kmp.theme.COUITheme
import io.github.suqi8.coui.kmp.utils.overScrollVertical
import io.github.suqi8.coui.kmp.utils.rememberCOUIFlingBehavior
import io.github.suqi8.coui.kmp.utils.scrollEndHaptic

/**
 * 加固栏目页：统计卡 + 厂商/来源/状态筛选 + 搜索 + 分页列表（行复用 [AppRow]），
 * 右上菜单扫描已安装 / 导入 / 导出 / 清空。版式照应用/游戏分类页。
 */
@Composable
fun HardeningTab(
    viewModel: HardeningViewModel,
    bottomPadding: Dp,
    onOpenDetail: (MarketAppInfo) -> Unit,
    isCurrentPage: Boolean = true,
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val queue by viewModel.queueState.collectAsStateWithLifecycle()
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val actions = rememberHardeningActions(onChanged = viewModel::refresh)
    val listState = rememberLazyListState()
    var showMenu by remember { mutableStateOf(false) }

    LaunchedEffect(isCurrentPage) {
        if (isCurrentPage) viewModel.refresh()
    }
    LaunchedEffect(listState) {
        snapshotFlow {
            val info = listState.layoutInfo
            val lastVisible = info.visibleItemsInfo.lastOrNull()?.index ?: -1
            lastVisible >= 0 && info.totalItemsCount > 0 && lastVisible >= info.totalItemsCount - 3
        }
            .distinctUntilChanged()
            .collect { atBottom -> if (atBottom) viewModel.loadMore() }
    }

    MainTabScaffold(
        title = stringResource(Res.string.nav_hardening),
        actions = {
            Box {
                Icon(
                    imageVector = COUIIcons.More,
                    contentDescription = stringResource(Res.string.nav_hardening),
                    tint = COUITheme.colorScheme.labelPrimary,
                    modifier = Modifier
                        .size(24.dp)
                        .clickable { showMenu = true },
                )
                OverlayListPopup(
                    show = showMenu,
                    alignment = PopupPositionProvider.Align.End,
                    onDismissRequest = { showMenu = false },
                ) {
                    ListPopupColumn {
                        DropdownImpl(
                            text = stringResource(Res.string.hardening_menu_scan_installed),
                            optionSize = 4,
                            isSelected = false,
                            index = 0,
                            onSelectedIndexChange = {
                                showMenu = false
                                actions.scanInstalled()
                            },
                        )
                        DropdownImpl(
                            text = stringResource(Res.string.hardening_import),
                            optionSize = 4,
                            isSelected = false,
                            index = 1,
                            onSelectedIndexChange = {
                                showMenu = false
                                actions.importLibrary()
                            },
                        )
                        DropdownImpl(
                            text = stringResource(Res.string.hardening_export),
                            optionSize = 4,
                            isSelected = false,
                            index = 2,
                            onSelectedIndexChange = {
                                showMenu = false
                                actions.exportLibrary()
                            },
                        )
                        DropdownImpl(
                            text = stringResource(Res.string.hardening_clear),
                            optionSize = 4,
                            isSelected = false,
                            index = 3,
                            onSelectedIndexChange = {
                                showMenu = false
                                actions.requestClear()
                            },
                        )
                    }
                }
            }
        },
    ) { topPadding, backdropModifier, scrollBehavior ->
        Box(modifier = Modifier.fillMaxSize().then(backdropModifier)) {
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .scrollEndHaptic()
                    .overScrollVertical()
                    .nestedScroll(scrollBehavior.nestedScrollConnection),
                verticalArrangement = Arrangement.spacedBy(12.dp),
                contentPadding = PaddingValues(
                    start = PageHorizontalPadding,
                    end = PageHorizontalPadding,
                    top = topPadding + PageVerticalPadding,
                    bottom = bottomPadding + PageVerticalPadding,
                ),
                flingBehavior = rememberCOUIFlingBehavior(),
            ) {
                item(key = "stats") {
                    Card(
                        modifier = Modifier.fillMaxWidth(),
                        insideMargin = PaddingValues(16.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceEvenly,
                        ) {
                            StatColumn(
                                value = state.stats.identified,
                                label = stringResource(Res.string.hardening_stats_identified),
                            )
                            StatColumn(
                                value = state.stats.protectedCount,
                                label = stringResource(Res.string.hardening_stats_protected),
                            )
                            StatColumn(
                                value = state.stats.vendorCount,
                                label = stringResource(Res.string.hardening_stats_vendors),
                            )
                        }
                    }
                }
                if (queue.pending > 0 || queue.running > 0 || actions.scanningInstalled || settings.paused) {
                    item(key = "queue") {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = when {
                                    actions.scanningInstalled -> stringResource(
                                        Res.string.hardening_scan_installed_running,
                                        actions.scanDone,
                                        actions.scanTotal,
                                    )
                                    settings.paused -> stringResource(Res.string.hardening_paused) +
                                        " · " + hardeningQueueText(queue)
                                    else -> hardeningQueueText(queue)
                                },
                                color = COUITheme.colorScheme.labelSecondaryVariant,
                                style = COUITheme.textStyles.bodyM,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = stringResource(
                                    if (settings.paused) Res.string.hardening_resume
                                    else Res.string.hardening_pause,
                                ),
                                color = COUITheme.colorScheme.primary,
                                style = COUITheme.textStyles.bodyM,
                                fontWeight = FontWeight.Medium,
                                modifier = Modifier
                                    .clickable { viewModel.setPaused(!settings.paused) }
                                    .padding(horizontal = 12.dp, vertical = 6.dp),
                            )
                        }
                    }
                }
                item(key = "search") {
                    TextField(
                        value = state.keyword,
                        onValueChange = viewModel::setKeyword,
                        label = stringResource(Res.string.hardening_search_hint),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                item(key = "status-filter") {
                    StatusFilterChips(
                        selected = state.statuses,
                        onToggle = viewModel::toggleStatus,
                    )
                }
                if (state.vendors.isNotEmpty()) {
                    item(key = "vendor-filter") {
                        VendorFilterChips(
                            vendors = state.vendors,
                            selected = state.vendor,
                            onSelect = viewModel::selectVendor,
                        )
                    }
                }
                item(key = "source-filter") {
                    SourceFilterChips(
                        selected = state.source,
                        onSelect = viewModel::selectSource,
                    )
                }
                if (state.loading && state.items.isEmpty()) {
                    item(key = "loading") {
                        LoadingBox(Modifier.fillParentMaxHeight(0.5f))
                    }
                } else if (state.items.isEmpty()) {
                    item(key = "empty") {
                        if (state.stats.identified == 0L) {
                            MarketEmptyState(
                                title = stringResource(Res.string.hardening_empty_title),
                                subtitle = stringResource(Res.string.hardening_empty_summary),
                                actionText = stringResource(
                                    Res.string.hardening_menu_scan_installed,
                                ),
                                onActionClick = actions::scanInstalled,
                                modifier = Modifier.fillParentMaxHeight(0.5f),
                            )
                        } else {
                            MarketEmptyState(
                                title = stringResource(Res.string.hardening_no_results),
                                modifier = Modifier.fillParentMaxHeight(0.5f),
                            )
                        }
                    }
                }
                // LazyColumn key 必须能存进 Bundle，HardeningKey 不行，用字符串键
                items(
                    state.items,
                    key = { "${it.key.channel}|${it.key.packageName}|${it.key.versionCode}" },
                ) { record ->
                    val app = record.toMarketAppInfo(
                        publisher = record.source?.let { appSourceLabel(it) }
                            ?: stringResource(Res.string.hardening_source_local),
                    )
                    AppRow(
                        app = app,
                        actionText = stringResource(Res.string.app_detail),
                        actionKind = AppActionKind.OPEN,
                        downloadState = null,
                        onOpenDetail = { onOpenDetail(app) },
                        onAction = { onOpenDetail(app) },
                        onInstallDownloaded = {},
                        onCancel = {},
                        hardeningRecord = record,
                    )
                }
                if (state.loadingMore) {
                    item(key = "loadmore") { LoadingBox() }
                }
            }
            CouiVerticalScrollBar(
                listState = listState,
                trackPadding = PaddingValues(top = topPadding, bottom = bottomPadding),
            )
        }
    }
    HardeningActionsDialogs(actions)
}

@Composable
private fun StatColumn(value: Long, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = value.toString(),
            color = COUITheme.colorScheme.labelPrimary,
            style = COUITheme.textStyles.headlineXS,
            fontWeight = FontWeight.Medium,
        )
        Text(
            text = label,
            color = COUITheme.colorScheme.labelSecondaryVariant,
            style = COUITheme.textStyles.bodyM,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun StatusFilterChips(
    selected: Set<HardeningStatus>,
    onToggle: (HardeningStatus) -> Unit,
) {
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        val options = listOf(
            HardeningStatus.PROTECTED to Res.string.hardening_filter_protected,
            HardeningStatus.FAKE to Res.string.hardening_filter_fake,
            HardeningStatus.NONE_DETECTED to Res.string.hardening_filter_none,
            HardeningStatus.UNKNOWN to Res.string.hardening_filter_unknown,
        )
        options.forEach { (status, labelRes) ->
            Chip(
                selected = status in selected,
                onClick = { onToggle(status) },
                label = stringResource(labelRes),
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VendorFilterChips(
    vendors: List<Pair<String, Long>>,
    selected: String?,
    onSelect: (String?) -> Unit,
) {
    // 厂商最多 48 种，chips 只展示数量靠前的，选中项不在前列时补上
    val shown = remember(vendors, selected) {
        val top = vendors.take(15)
        if (selected != null && top.none { it.first == selected }) {
            vendors.firstOrNull { it.first == selected }?.let { top + it } ?: top
        } else {
            top
        }
    }
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Chip(
            selected = selected == null,
            onClick = { onSelect(null) },
            label = stringResource(Res.string.hardening_filter_all_vendors),
        )
        shown.forEach { (vendor, count) ->
            Chip(
                selected = selected == vendor,
                onClick = { onSelect(if (selected == vendor) null else vendor) },
                label = "$vendor · $count",
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SourceFilterChips(
    selected: AppSource?,
    onSelect: (AppSource?) -> Unit,
) {
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Chip(
            selected = selected == null,
            onClick = { onSelect(null) },
            label = stringResource(Res.string.hardening_filter_all_sources),
        )
        AppSource.entries.forEach { source ->
            Chip(
                selected = selected == source,
                onClick = { onSelect(if (selected == source) null else source) },
                label = appSourceLabel(source),
            )
        }
    }
}

/** 记录快照转列表行模型（栏目行复用 AppRow；本地/导入无渠道时详情按小米源打开）。 */
private fun HardeningRecord.toMarketAppInfo(publisher: String): MarketAppInfo = MarketAppInfo(
    appId = appId,
    packageName = packageName,
    displayName = appName.ifBlank { packageName },
    publisherName = publisher,
    versionName = versionName,
    versionCode = versionCode,
    // 本地/导入记录图标为空时按包名取已装应用图标（与已安装页同一机制），旧记录也能显示
    icon = icon.ifBlank { if (source == null) installedAppIconUri(packageName) else "" },
    apkSize = apkSize,
    ratingScore = 0.0,
    openLink = openLink,
    source = source ?: AppSource.XIAOMI,
)
