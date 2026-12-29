package top.app.market.ui.component

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import top.app.market.domain.hardening.HardeningImportPreview
import top.app.market.domain.repository.HardeningRepository
import top.app.market.platform.UiPlatform
import top.app.market.resources.Res
import top.app.market.resources.cancel
import top.app.market.resources.confirm
import top.app.market.resources.hardening_clear
import top.app.market.resources.hardening_clear_confirm
import top.app.market.resources.hardening_cleared
import top.app.market.resources.hardening_export_done
import top.app.market.resources.hardening_export_failed
import top.app.market.resources.hardening_import_added
import top.app.market.resources.hardening_import_conflicts
import top.app.market.resources.hardening_import_done
import top.app.market.resources.hardening_import_failed
import top.app.market.resources.hardening_import_preview_title
import top.app.market.resources.hardening_import_skipped
import top.app.market.resources.hardening_import_updated
import top.app.market.resources.hardening_scan_installed_done
import top.app.market.ui.component.blur.panelBlur
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.getString
import org.jetbrains.compose.resources.stringResource
import org.koin.compose.koinInject
import io.github.suqi8.coui.kmp.basic.Text
import io.github.suqi8.coui.kmp.blur.MaterialBlurDefaults
import io.github.suqi8.coui.kmp.layout.DialogButtonBar
import io.github.suqi8.coui.kmp.layout.DialogButtonBarAction
import io.github.suqi8.coui.kmp.layout.DialogDefaults
import io.github.suqi8.coui.kmp.overlay.OverlayDialog
import io.github.suqi8.coui.kmp.theme.COUITheme

/**
 * 加固导入 / 导出 / 清空 / 扫描已安装的共享动作宿主（设置页与加固栏目共用同一套对话框）。
 * 导入先预览四数、确认才落库；导出走平台文件保存/分享。
 */
class HardeningActionsState internal constructor(
    private val scope: CoroutineScope,
    private val repository: HardeningRepository,
    private val uiPlatform: UiPlatform,
    private val onChanged: () -> Unit,
) {
    var importPreview by mutableStateOf<HardeningImportPreview?>(null)
        private set
    var showClearConfirm by mutableStateOf(false)
        private set
    var scanningInstalled by mutableStateOf(false)
        private set
    var scanDone by mutableIntStateOf(0)
        private set
    var scanTotal by mutableIntStateOf(0)
        private set
    private var busy by mutableStateOf(false)

    fun scanInstalled() {
        if (scanningInstalled) return
        scanningInstalled = true
        scanDone = 0
        scanTotal = 0
        scope.launch {
            try {
                val count = repository.scanInstalledAndSaved { done, total ->
                    scanDone = done
                    scanTotal = total
                }
                uiPlatform.showToast(getString(Res.string.hardening_scan_installed_done, count))
                onChanged()
            } finally {
                scanningInstalled = false
            }
        }
    }

    fun importLibrary() {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val json = uiPlatform.pickTextFile() ?: return@launch
                importPreview = repository.previewImport(json)
            } catch (e: Exception) {
                uiPlatform.showToast(
                    getString(Res.string.hardening_import_failed, e.message.orEmpty()),
                )
            } finally {
                busy = false
            }
        }
    }

    fun confirmImport() {
        val preview = importPreview ?: return
        importPreview = null
        scope.launch {
            try {
                val written = repository.applyImport(preview)
                uiPlatform.showToast(getString(Res.string.hardening_import_done, written))
                onChanged()
            } catch (e: Exception) {
                uiPlatform.showToast(
                    getString(Res.string.hardening_import_failed, e.message.orEmpty()),
                )
            }
        }
    }

    fun exportLibrary() {
        if (busy) return
        busy = true
        scope.launch {
            try {
                val json = repository.exportJson()
                val saved = uiPlatform.saveTextFile(EXPORT_FILE_NAME, json)
                uiPlatform.showToast(
                    getString(
                        if (saved) Res.string.hardening_export_done
                        else Res.string.hardening_export_failed,
                    ),
                )
            } catch (_: Exception) {
                uiPlatform.showToast(getString(Res.string.hardening_export_failed))
            } finally {
                busy = false
            }
        }
    }

    fun requestClear() {
        showClearConfirm = true
    }

    fun confirmClear() {
        showClearConfirm = false
        scope.launch {
            repository.clearAll()
            uiPlatform.showToast(getString(Res.string.hardening_cleared))
            onChanged()
        }
    }

    fun dismissImportPreview() {
        importPreview = null
    }

    fun dismissClearConfirm() {
        showClearConfirm = false
    }

    companion object {
        const val EXPORT_FILE_NAME = "appmarket-hardening.json"
    }
}

@Composable
fun rememberHardeningActions(onChanged: () -> Unit = {}): HardeningActionsState {
    val repository = koinInject<HardeningRepository>()
    val uiPlatform = koinInject<UiPlatform>()
    val scope = rememberCoroutineScope()
    return remember(repository, uiPlatform, scope, onChanged) {
        HardeningActionsState(scope, repository, uiPlatform, onChanged)
    }
}

/** 导入预览（新增/更新/冲突/跳过）与清空确认对话框，挂在调用方组合树里。 */
@Composable
fun HardeningActionsDialogs(state: HardeningActionsState) {
    val preview = state.importPreview
    if (preview != null) {
        val blur = panelBlur(MaterialBlurDefaults::dialog)
        OverlayDialog(
            show = true,
            title = stringResource(Res.string.hardening_import_preview_title),
            backgroundModifier = blur?.backgroundModifier ?: Modifier,
            backgroundColor = blur?.backgroundColor ?: DialogDefaults.backgroundColor(),
            materialStroke = blur != null,
            onDismissRequest = state::dismissImportPreview,
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                PreviewLine(stringResource(Res.string.hardening_import_added, preview.added))
                PreviewLine(stringResource(Res.string.hardening_import_updated, preview.updated))
                PreviewLine(
                    stringResource(Res.string.hardening_import_conflicts, preview.conflicts),
                )
                PreviewLine(stringResource(Res.string.hardening_import_skipped, preview.skipped))
            }
            DialogButtonBar(
                negative = DialogButtonBarAction(
                    text = stringResource(Res.string.cancel),
                    onClick = state::dismissImportPreview,
                ),
                positive = DialogButtonBarAction(
                    text = stringResource(Res.string.confirm),
                    recommended = true,
                    onClick = state::confirmImport,
                ),
            )
        }
    }
    if (state.showClearConfirm) {
        val blur = panelBlur(MaterialBlurDefaults::dialog)
        OverlayDialog(
            show = true,
            title = stringResource(Res.string.hardening_clear),
            summary = stringResource(Res.string.hardening_clear_confirm),
            backgroundModifier = blur?.backgroundModifier ?: Modifier,
            backgroundColor = blur?.backgroundColor ?: DialogDefaults.backgroundColor(),
            materialStroke = blur != null,
            onDismissRequest = state::dismissClearConfirm,
        ) {
            DialogButtonBar(
                negative = DialogButtonBarAction(
                    text = stringResource(Res.string.cancel),
                    onClick = state::dismissClearConfirm,
                ),
                positive = null,
                neutral = DialogButtonBarAction(
                    text = stringResource(Res.string.confirm),
                    onClick = state::confirmClear,
                ),
            )
        }
    }
}

@Composable
private fun PreviewLine(text: String) {
    Text(
        text = text,
        color = COUITheme.colorScheme.labelPrimary,
        style = COUITheme.textStyles.bodyM,
    )
}
