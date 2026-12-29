package top.app.market.domain.hardening

/** 导入预览统计。 */
data class HardeningImportPreview(
    val added: Int = 0,
    val updated: Int = 0,
    val conflicts: Int = 0,
    val skipped: Int = 0,
    /** 预览通过后真正要写入的记录（已按合并规则算好胜者）。 */
    val merged: List<HardeningRecord> = emptyList(),
)

/**
 * 记录合并规则（导入与扫描落库共用）：
 * 本地实扫 > 远程 Range > 导入；同级取 scannedAt 新者；
 * UNKNOWN 不覆盖已有确定结论；厂商冲突保留胜者并标 conflict。
 */
object HardeningMerge {

    /** 返回胜者；[incoming] 没赢时返回 [existing]（可能带 conflict 标记）。 */
    fun merge(existing: HardeningRecord?, incoming: HardeningRecord): HardeningRecord {
        if (existing == null) return incoming
        val winner = when {
            existing.status != HardeningStatus.UNKNOWN &&
                incoming.status == HardeningStatus.UNKNOWN -> existing
            existing.status == HardeningStatus.UNKNOWN &&
                incoming.status != HardeningStatus.UNKNOWN -> incoming
            incoming.method.priority != existing.method.priority ->
                if (incoming.method.priority > existing.method.priority) incoming else existing
            incoming.scannedAt >= existing.scannedAt -> incoming
            else -> existing
        }
        val conflict = existing.vendor != null && incoming.vendor != null &&
            existing.vendor != incoming.vendor
        // 胜者缺展示快照时用败者的补齐，避免栏目里没名字/图标
        val loser = if (winner === incoming) existing else incoming
        return winner.copy(
            appName = winner.appName.ifBlank { loser.appName },
            icon = winner.icon.ifBlank { loser.icon },
            versionName = winner.versionName.ifBlank { loser.versionName },
            apkSize = if (winner.apkSize > 0) winner.apkSize else loser.apkSize,
            apkMd5 = winner.apkMd5 ?: loser.apkMd5,
            apkSha256 = winner.apkSha256 ?: loser.apkSha256,
            appId = if (winner.appId > 0) winner.appId else loser.appId,
            openLink = winner.openLink.ifBlank { loser.openLink },
            conflict = winner.conflict || conflict,
        )
    }

    /** 对一批待导入记录算预览（不写库）。 */
    fun preview(
        existing: Map<HardeningKey, HardeningRecord>,
        incoming: List<HardeningRecord>,
    ): HardeningImportPreview {
        var added = 0
        var updated = 0
        var conflicts = 0
        var skipped = 0
        val merged = ArrayList<HardeningRecord>()
        // 同批内同 key 先自合并，避免重复计数
        val deduped = LinkedHashMap<HardeningKey, HardeningRecord>()
        for (record in incoming) {
            val prev = deduped[record.key]
            deduped[record.key] = if (prev == null) record else merge(prev, record)
        }
        for ((key, record) in deduped) {
            val current = existing[key]
            if (current == null) {
                added++
                merged += record
                continue
            }
            val winner = merge(current, record)
            val isConflict = current.vendor != null && record.vendor != null &&
                current.vendor != record.vendor
            when {
                winner == current && !isConflict -> skipped++
                else -> {
                    if (isConflict) conflicts++ else updated++
                    merged += winner
                }
            }
        }
        return HardeningImportPreview(added, updated, conflicts, skipped, merged)
    }
}
