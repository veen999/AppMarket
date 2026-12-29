package top.app.market.ui.screen

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import top.app.market.domain.hardening.HardeningScanPriority
import top.app.market.domain.model.market.AppSource
import top.app.market.domain.repository.HardeningRepository
import top.app.market.resources.Res
import top.app.market.resources.confirm
import top.app.market.resources.hardening_channels
import top.app.market.resources.hardening_channels_enabled
import top.app.market.resources.hardening_channels_none
import top.app.market.resources.hardening_channels_summary
import top.app.market.resources.hardening_clear
import top.app.market.resources.hardening_export
import top.app.market.resources.hardening_export_summary
import top.app.market.resources.hardening_import
import top.app.market.resources.hardening_import_summary
import top.app.market.resources.hardening_menu_scan_installed
import top.app.market.resources.hardening_priority
import top.app.market.resources.hardening_priority_app
import top.app.market.resources.hardening_priority_game
import top.app.market.resources.hardening_priority_summary
import top.app.market.resources.hardening_records_count
import top.app.market.resources.hardening_scan_installed_running
import top.app.market.resources.hardening_scan_installed_summary
import top.app.market.resources.hardening_threads
import top.app.market.resources.hardening_threads_summary
import top.app.market.resources.hardening_wifi_only
import top.app.market.resources.hardening_wifi_only_summary
import top.app.market.resources.settings_section_hardening
import top.app.market.resources.hardening_scan
import top.app.market.resources.hardening_scan_off_summary
import top.app.market.resources.hardening_scan_on_summary
import top.app.market.ui.component.HardeningActionsState
import top.app.market.ui.component.PageHorizontalPadding
import top.app.market.ui.component.blur.panelBlur
import top.app.market.ui.component.hardeningQueueText
import top.app.market.ui.util.appSourceLabel
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource
import org.koin.compose.koinInject
import io.github.suqi8.coui.kmp.basic.Card
import io.github.suqi8.coui.kmp.basic.CardListGroup
import io.github.suqi8.coui.kmp.basic.Text
import io.github.suqi8.coui.kmp.blur.MaterialBlurDefaults
import io.github.suqi8.coui.kmp.layout.DialogButtonBar
import io.github.suqi8.coui.kmp.layout.DialogButtonBarAction
import io.github.suqi8.coui.kmp.layout.DialogDefaults
import io.github.suqi8.coui.kmp.overlay.OverlayDialog
import io.github.suqi8.coui.kmp.preference.ArrowPreference
import io.github.suqi8.coui.kmp.preference.OverlayDropdownPreference
import io.github.suqi8.coui.kmp.preference.PreferenceCategory
import io.github.suqi8.coui.kmp.preference.PreferenceCategoryDefaults
import io.github.suqi8.coui.kmp.preference.SwitchPreference
import io.github.suqi8.coui.kmp.theme.COUITheme

/**
 * 设置页「加固」组（「下载与安装」后）：渠道不铺开——一行显示已启用数，
 * 点开弹出 13 渠道多选列表（默认全关、可滚动）；其余为优先/线程/Wi-Fi/
 * 扫描已安装/导入导出/记录数/清空/队列进度。
 */
@Composable
fun HardeningSettingsSection(
    actions: HardeningActionsState,
    onOpenChannels: () -> Unit,
    onOpenRecords: () -> Unit = {},
) {
    val repository = koinInject<HardeningRepository>()
    val settings by repository.settings.collectAsStateWithLifecycle()
    val queue by repository.queueState.collectAsStateWithLifecycle()
    val recordCount by repository.recordCount.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()

    PreferenceCategory(
        title = stringResource(Res.string.settings_section_hardening),
        modifier = Modifier.padding(top = PreferenceCategoryDefaults.TopMarginLarge),
    )
    Card(modifier = Modifier.fillMaxWidth().padding(horizontal = PageHorizontalPadding)) {
        CardListGroup {
            item(key = "hardening-channels") {
                ArrowPreference(
                    title = stringResource(Res.string.hardening_channels),
                    summary = stringResource(Res.string.hardening_channels_summary),
                    endActions = {
                        Text(
                            text = if (settings.enabledChannels.isEmpty()) {
                                stringResource(Res.string.hardening_channels_none)
                            } else {
                                stringResource(
                                    Res.string.hardening_channels_enabled,
                                    settings.enabledChannels.size,
                                )
                            },
                            color = COUITheme.colorScheme.labelTertiary,
                        )
                    },
                    onClick = onOpenChannels,
                )
            }
            item(key = "hardening-priority") {
                OverlayDropdownPreference(
                    title = stringResource(Res.string.hardening_priority),
                    summary = stringResource(Res.string.hardening_priority_summary),
                    items = listOf(
                        stringResource(Res.string.hardening_priority_app),
                        stringResource(Res.string.hardening_priority_game),
                    ),
                    selectedIndex = if (settings.priority == HardeningScanPriority.GAME_FIRST) 1 else 0,
                    onSelectedIndexChange = { index ->
                        scope.launch {
                            repository.setPriority(
                                if (index == 1) HardeningScanPriority.GAME_FIRST
                                else HardeningScanPriority.APP_FIRST,
                            )
                        }
                    },
                )
            }
            item(key = "hardening-threads") {
                OverlayDropdownPreference(
                    title = stringResource(Res.string.hardening_threads),
                    summary = stringResource(Res.string.hardening_threads_summary),
                    items = (1..16).map { it.toString() },
                    selectedIndex = (settings.threadCount - 1).coerceIn(0, 15),
                    onSelectedIndexChange = { index ->
                        scope.launch { repository.setThreadCount(index + 1) }
                    },
                )
            }
            item(key = "hardening-wifi-only") {
                SwitchPreference(
                    title = stringResource(Res.string.hardening_wifi_only),
                    summary = stringResource(Res.string.hardening_wifi_only_summary),
                    checked = settings.wifiOnly,
                    onCheckedChange = { value ->
                        scope.launch { repository.setWifiOnly(value) }
                    },
                )
            }
            item(key = "hardening-paused") {
                SwitchPreference(
                    title = stringResource(Res.string.hardening_scan),
                    summary = stringResource(
                        if (settings.paused) Res.string.hardening_scan_off_summary
                        else Res.string.hardening_scan_on_summary,
                    ),
                    checked = !settings.paused,
                    onCheckedChange = { value ->
                        scope.launch { repository.setPaused(!value) }
                    },
                )
            }
            item(key = "hardening-scan-installed") {
                ArrowPreference(
                    title = stringResource(Res.string.hardening_menu_scan_installed),
                    summary = if (actions.scanningInstalled) {
                        stringResource(
                            Res.string.hardening_scan_installed_running,
                            actions.scanDone,
                            actions.scanTotal,
                        )
                    } else {
                        stringResource(Res.string.hardening_scan_installed_summary)
                    },
                    onClick = actions::scanInstalled,
                )
            }
            item(key = "hardening-import") {
                ArrowPreference(
                    title = stringResource(Res.string.hardening_import),
                    summary = stringResource(Res.string.hardening_import_summary),
                    onClick = actions::importLibrary,
                )
            }
            item(key = "hardening-export") {
                ArrowPreference(
                    title = stringResource(Res.string.hardening_export),
                    summary = stringResource(Res.string.hardening_export_summary),
                    onClick = actions::exportLibrary,
                )
            }
            item(key = "hardening-records") {
                ArrowPreference(
                    title = stringResource(
                        Res.string.hardening_records_count,
                        recordCount.toInt(),
                    ),
                    summary = hardeningQueueText(queue),
                    onClick = onOpenRecords,
                )
            }
            item(key = "hardening-clear") {
                // 清空是破坏性动作：红色普通可点行，不用右箭头（不是跳转）
                Text(
                    text = stringResource(Res.string.hardening_clear),
                    color = COUITheme.colorScheme.error,
                    style = COUITheme.textStyles.headlineXS,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = actions::requestClear)
                        .padding(horizontal = 24.dp, vertical = 16.dp),
                )
            }
        }
    }

}

/**
 * 渠道多选弹窗（13 渠道名+开关、默认全关、可滚动）。
 * 独立于设置列表项渲染，设置搜索里点开也能显示。
 */
@Composable
fun HardeningChannelPickerDialog(
    show: Boolean,
    onDismiss: () -> Unit,
) {
    if (!show) return
    val repository = koinInject<HardeningRepository>()
    val settings by repository.settings.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val blur = panelBlur(MaterialBlurDefaults::dialog)
    OverlayDialog(
        show = true,
        title = stringResource(Res.string.hardening_channels),
        summary = stringResource(Res.string.hardening_channels_summary),
        backgroundModifier = blur?.backgroundModifier ?: Modifier,
        backgroundColor = blur?.backgroundColor ?: DialogDefaults.backgroundColor(),
        materialStroke = blur != null,
        onDismissRequest = { onDismiss() },
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 440.dp)
                .verticalScroll(rememberScrollState()),
        ) {
            AppSource.entries.forEach { source ->
                SwitchPreference(
                    title = appSourceLabel(source),
                    checked = source in settings.enabledChannels,
                    onCheckedChange = { enabled ->
                        scope.launch { repository.setChannelEnabled(source, enabled) }
                    },
                )
            }
        }
        DialogButtonBar(
            negative = null,
            positive = DialogButtonBarAction(
                text = stringResource(Res.string.confirm),
                recommended = true,
                onClick = { onDismiss() },
            ),
        )
    }
}

/** 设置搜索副本：加固组每一项都可搜到，动作与设置页本体一致。 */
@Composable
internal fun hardeningSearchEntries(
    actions: HardeningActionsState,
    onOpenChannels: () -> Unit,
    onOpenRecords: () -> Unit = {},
): List<SettingsSearchEntry> {
    val repository = koinInject<HardeningRepository>()
    val settings by repository.settings.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    return listOf(
        SettingsSearchEntry.Link(
            title = stringResource(Res.string.hardening_channels),
            summary = stringResource(Res.string.hardening_channels_summary),
            onClick = onOpenChannels,
        ),
        SettingsSearchEntry.Dropdown(
            title = stringResource(Res.string.hardening_priority),
            summary = stringResource(Res.string.hardening_priority_summary),
            items = listOf(
                stringResource(Res.string.hardening_priority_app),
                stringResource(Res.string.hardening_priority_game),
            ),
            selectedIndex = if (settings.priority == HardeningScanPriority.GAME_FIRST) 1 else 0,
            onSelect = { index ->
                scope.launch {
                    repository.setPriority(
                        if (index == 1) HardeningScanPriority.GAME_FIRST
                        else HardeningScanPriority.APP_FIRST,
                    )
                }
            },
        ),
        SettingsSearchEntry.Dropdown(
            title = stringResource(Res.string.hardening_threads),
            summary = stringResource(Res.string.hardening_threads_summary),
            items = (1..16).map { it.toString() },
            selectedIndex = (settings.threadCount - 1).coerceIn(0, 15),
            onSelect = { index -> scope.launch { repository.setThreadCount(index + 1) } },
        ),
        SettingsSearchEntry.Switch(
            title = stringResource(Res.string.hardening_wifi_only),
            summary = stringResource(Res.string.hardening_wifi_only_summary),
            checked = settings.wifiOnly,
            onChecked = { value -> scope.launch { repository.setWifiOnly(value) } },
        ),
        SettingsSearchEntry.Switch(
            title = stringResource(Res.string.hardening_scan),
            summary = stringResource(
                if (settings.paused) Res.string.hardening_scan_off_summary
                else Res.string.hardening_scan_on_summary,
            ),
            checked = !settings.paused,
            onChecked = { value -> scope.launch { repository.setPaused(!value) } },
        ),
        SettingsSearchEntry.Link(
            title = stringResource(Res.string.hardening_menu_scan_installed),
            summary = stringResource(Res.string.hardening_scan_installed_summary),
            onClick = actions::scanInstalled,
        ),
        SettingsSearchEntry.Link(
            title = stringResource(Res.string.hardening_import),
            summary = stringResource(Res.string.hardening_import_summary),
            onClick = actions::importLibrary,
        ),
        SettingsSearchEntry.Link(
            title = stringResource(Res.string.hardening_export),
            summary = stringResource(Res.string.hardening_export_summary),
            onClick = actions::exportLibrary,
        ),
        SettingsSearchEntry.Link(
            title = stringResource(
                Res.string.hardening_records_count,
                repository.recordCount.collectAsStateWithLifecycle().value.toInt(),
            ),
            summary = null,
            onClick = onOpenRecords,
        ),
        SettingsSearchEntry.Link(
            title = stringResource(Res.string.hardening_clear),
            summary = null,
            onClick = actions::requestClear,
        ),
    )
}
