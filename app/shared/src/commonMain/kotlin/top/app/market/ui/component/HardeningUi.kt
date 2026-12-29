package top.app.market.ui.component

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import top.app.market.domain.hardening.HardeningKey
import top.app.market.domain.hardening.HardeningMethod
import top.app.market.domain.model.market.MarketAppInfo
import top.app.market.domain.hardening.HardeningQueueState
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.resources.Res
import top.app.market.resources.confirm
import top.app.market.resources.date_full
import top.app.market.resources.hardening_conflict_no
import top.app.market.resources.hardening_conflict_yes
import top.app.market.resources.hardening_evidence_conflict
import top.app.market.resources.hardening_evidence_fake_check
import top.app.market.resources.hardening_evidence_features
import top.app.market.resources.hardening_evidence_method
import top.app.market.resources.hardening_evidence_time
import top.app.market.resources.hardening_evidence_title
import top.app.market.resources.hardening_fake_check_done
import top.app.market.resources.hardening_fake_check_incomplete
import top.app.market.resources.hardening_fake_vendor
import top.app.market.resources.hardening_method_imported
import top.app.market.resources.hardening_method_local
import top.app.market.resources.hardening_method_remote
import top.app.market.resources.hardening_no_evidence
import top.app.market.resources.hardening_queue_idle
import top.app.market.resources.hardening_queue_progress
import top.app.market.resources.hardening_status_failed
import top.app.market.resources.hardening_status_none
import top.app.market.resources.hardening_status_unknown
import top.app.market.ui.component.blur.panelBlur
import top.app.market.ui.util.formatTimeHm
import top.app.market.ui.util.localDateOf
import kotlinx.datetime.number
import org.jetbrains.compose.resources.stringResource
import io.github.suqi8.coui.kmp.basic.TagView
import io.github.suqi8.coui.kmp.basic.TagViewDefaults
import io.github.suqi8.coui.kmp.basic.Text
import io.github.suqi8.coui.kmp.blur.MaterialBlurDefaults
import io.github.suqi8.coui.kmp.layout.DialogButtonBar
import io.github.suqi8.coui.kmp.layout.DialogButtonBarAction
import io.github.suqi8.coui.kmp.layout.DialogDefaults
import io.github.suqi8.coui.kmp.overlay.OverlayDialog
import io.github.suqi8.coui.kmp.theme.COUITheme

/** 通用小标签（COUI [TagView]），与搜索页来源/广告标签同款。 */
@Composable
internal fun AppTag(
    text: String,
    modifier: Modifier = Modifier,
    containerColor: androidx.compose.ui.graphics.Color =
        COUITheme.colorScheme.labelSecondaryVariant.copy(alpha = 0.15f),
    contentColor: androidx.compose.ui.graphics.Color = COUITheme.colorScheme.labelSecondaryVariant,
) {
    TagView(
        text = text,
        modifier = modifier,
        colors = TagViewDefaults.tagViewColors(
            containerColor = containerColor,
            contentColor = contentColor,
        ),
        insideMargin = PaddingValues(horizontal = 5.dp, vertical = 1.dp),
    )
}

/**
 * 列表行厂商标签：已加固主题色浅底、伪加固警示色「伪·厂商」；
 * 未检测到 / 未识别 / 无记录不占位。长厂商名限宽省略，不挤没同行版本文字。
 */
@Composable
fun HardeningTag(record: HardeningRecord?, modifier: Modifier = Modifier) {
    val vendor = record?.vendor?.takeIf { it.isNotBlank() } ?: return
    // 小字号标签：比公司名（bodyM）小一号，高度不超过同行大小文字，
    // 不能因为加了标签撑大整个列表行
    val (text, container, content) = when (record.status) {
        HardeningStatus.PROTECTED -> Triple(
            vendor,
            COUITheme.colorScheme.primary.copy(alpha = 0.14f),
            COUITheme.colorScheme.primary,
        )
        HardeningStatus.FAKE -> Triple(
            stringResource(Res.string.hardening_fake_vendor, vendor),
            COUITheme.colorScheme.error.copy(alpha = 0.14f),
            COUITheme.colorScheme.error,
        )
        HardeningStatus.NONE_DETECTED, HardeningStatus.UNKNOWN -> return
    }
    Box(
        modifier = modifier
            .widthIn(max = 132.dp)
            .background(container, RoundedCornerShape(4.dp))
            .padding(horizontal = 4.dp, vertical = 1.dp),
    ) {
        Text(
            text = text,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            fontSize = 10.sp,
            lineHeight = 12.sp,
            color = content,
        )
    }
}


/**
 * 列表行取加固记录：精确键 → vc=0 别名键 → 同渠道同包同版本名。
 * 列表项 versionCode 常为 0（小米分类）或与落库真实 vc 不一致，只查精确键会丢标签；
 * 版本名不同不回退，避免旧版本结论套到新版本。记录回填靠 ensureScanned 的 loadRecord。
 */
fun Map<HardeningKey, HardeningRecord>.recordForApp(app: MarketAppInfo): HardeningRecord? {
    this[HardeningKey(app.source.token, app.packageName, app.versionCode)]?.let { return it }
    this[HardeningKey(app.source.token, app.packageName, 0L)]?.let { alias ->
        if (app.versionName.isBlank() || alias.versionName == app.versionName) return alias
    }
    if (app.versionName.isBlank()) return null
    return values
        .filter {
            it.packageName == app.packageName &&
                it.source == app.source &&
                it.versionName == app.versionName
        }
        .maxByOrNull { it.scannedAt }
}

/** 详情/栏目用的状态文案：厂商名 / 伪·厂商 / 未检测到 / 未识别。 */
@Composable
fun hardeningStatusText(record: HardeningRecord?): String {
    val vendor = record?.vendor?.takeIf { it.isNotBlank() }
    return when {
        record == null -> stringResource(Res.string.hardening_status_unknown)
        record.status == HardeningStatus.PROTECTED && vendor != null -> vendor
        record.status == HardeningStatus.FAKE && vendor != null ->
            stringResource(Res.string.hardening_fake_vendor, vendor)

        record.status == HardeningStatus.NONE_DETECTED ->
            stringResource(Res.string.hardening_status_none)

        // 扫过但没识别出来（Range 不支持等）与从未扫过区分
        record.status == HardeningStatus.UNKNOWN ->
            stringResource(Res.string.hardening_status_failed)

        else -> stringResource(Res.string.hardening_status_unknown)
    }
}

@Composable
fun hardeningMethodText(method: HardeningMethod): String = stringResource(
    when (method) {
        HardeningMethod.LOCAL -> Res.string.hardening_method_local
        HardeningMethod.REMOTE_RANGE -> Res.string.hardening_method_remote
        HardeningMethod.IMPORTED -> Res.string.hardening_method_imported
    },
)

/** 队列进度一行文案（设置页 / 加固栏目共用）。 */
@Composable
fun hardeningQueueText(queue: HardeningQueueState): String =
    if (queue.pending == 0 && queue.running == 0) {
        stringResource(Res.string.hardening_queue_idle)
    } else {
        stringResource(
            Res.string.hardening_queue_progress,
            queue.pending,
            queue.running,
            queue.doneThisSession,
        )
    }

/** 证据弹窗：命中特征 / 识别方式 / 时间 / 伪检是否完整 / 冲突。 */
@Composable
fun HardeningEvidenceDialog(
    record: HardeningRecord?,
    onDismiss: () -> Unit,
) {
    if (record == null) return
    val blur = panelBlur(MaterialBlurDefaults::dialog)
    OverlayDialog(
        show = true,
        title = stringResource(Res.string.hardening_evidence_title),
        summary = hardeningStatusText(record),
        backgroundModifier = blur?.backgroundModifier ?: Modifier,
        backgroundColor = blur?.backgroundColor ?: DialogDefaults.backgroundColor(),
        materialStroke = blur != null,
        onDismissRequest = onDismiss,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = 420.dp)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            EvidenceLine(
                label = stringResource(Res.string.hardening_evidence_features),
                value = record.evidence.takeIf { it.isNotEmpty() }?.joinToString("\n")
                    ?: stringResource(Res.string.hardening_no_evidence),
            )
            EvidenceLine(
                label = stringResource(Res.string.hardening_evidence_method),
                value = hardeningMethodText(record.method),
            )
            if (record.scannedAt > 0L) {
                val date = localDateOf(record.scannedAt)
                EvidenceLine(
                    label = stringResource(Res.string.hardening_evidence_time),
                    value = stringResource(
                        Res.string.date_full,
                        date.year,
                        date.month.number,
                        date.day,
                    ) + " " + formatTimeHm(record.scannedAt),
                )
            }
            EvidenceLine(
                label = stringResource(Res.string.hardening_evidence_fake_check),
                value = stringResource(
                    if (record.fakeCheckDone) {
                        Res.string.hardening_fake_check_done
                    } else {
                        Res.string.hardening_fake_check_incomplete
                    },
                ),
            )
            EvidenceLine(
                label = stringResource(Res.string.hardening_evidence_conflict),
                value = stringResource(
                    if (record.conflict) Res.string.hardening_conflict_yes
                    else Res.string.hardening_conflict_no,
                ),
            )
        }
        DialogButtonBar(
            negative = null,
            positive = DialogButtonBarAction(
                text = stringResource(Res.string.confirm),
                recommended = true,
                onClick = onDismiss,
            ),
        )
    }
}

@Composable
private fun EvidenceLine(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = label,
            color = COUITheme.colorScheme.labelSecondaryVariant,
            style = COUITheme.textStyles.bodyM,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
        )
        Text(
            text = value,
            color = COUITheme.colorScheme.labelPrimary,
            style = COUITheme.textStyles.bodyM,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
    }
}
