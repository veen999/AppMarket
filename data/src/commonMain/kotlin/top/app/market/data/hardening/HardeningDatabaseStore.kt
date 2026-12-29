package top.app.market.data.hardening

import app.cash.sqldelight.db.SqlDriver
import top.app.market.data.hardening.db.HardeningDatabase
import top.app.market.data.hardening.db.Scan_task
import top.app.market.domain.hardening.HardeningKey
import top.app.market.domain.hardening.HardeningMethod
import top.app.market.domain.hardening.HardeningQuery
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningStats
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.model.market.AppSource

/**
 * 加固识别库的 SQLDelight 封装：记录/证据/扫描队列三表。
 * 同步 API，调用方（仓库）负责切 IO 线程与串行化；批量写走事务。
 * WAL / foreign_keys 由平台 driver 创建时打开（见两端 HardeningDatabaseDriver）。
 */
internal class HardeningDatabaseStore(driver: SqlDriver) {

    private val database = HardeningDatabase(driver)
    private val queries = database.hardeningQueries

    // ---- 记录 ----

    fun upsertRecord(record: HardeningRecord, now: Long) {
        database.transaction { upsertRecordInTransaction(record, now) }
    }

    /** 事务批量写（导入/批量扫描结果攒批提交，坏一条整批回滚）。 */
    fun upsertRecords(records: List<HardeningRecord>, now: Long) {
        if (records.isEmpty()) return
        database.transaction { records.forEach { upsertRecordInTransaction(it, now) } }
    }

    private fun upsertRecordInTransaction(record: HardeningRecord, now: Long) {
        queries.upsertRecord(
            record.source?.token ?: "",
            record.packageName,
            record.versionCode,
            record.versionName,
            record.apkSize,
            record.apkSha256,
            record.status.name,
            record.vendor,
            record.method.name,
            record.appName,
            record.icon,
            record.ruleVersion.toLong(),
            record.scannedAt,
            now,
            if (record.conflict) 1L else 0L,
            if (record.fakeCheckDone) 1L else 0L,
            record.appId,
            record.openLink,
            record.apkMd5,
        )
        val id = queries.selectRecordIdByKey(
            record.source?.token ?: "",
            record.packageName,
            record.versionCode,
        ).executeAsOne()
        queries.deleteEvidenceForRecord(id)
        record.evidence.forEachIndexed { index, evidence ->
            queries.insertEvidence(id, evidenceKind(evidence), evidence, index.toLong())
        }
    }

    fun recordByKey(key: HardeningKey): HardeningRecord? =
        groupRows(
            queries.selectRecordByKey(key.channel, key.packageName, key.versionCode)
                .executeAsList()
                .map { it.toRaw() },
        ).firstOrNull()

    /** 某渠道某包最近一条记录（详情回退用，版本一致性由调用方校验）。 */
    fun latestRecordByChannelPackage(channel: String, packageName: String): HardeningRecord? =
        groupRows(
            queries.selectLatestRecordByChannelPackage(channel, packageName)
                .executeAsList()
                .map { it.toRaw() },
        ).firstOrNull()

    /** 启动缓存窗口：最近扫描的 [limit] 条。 */
    fun recentRecords(limit: Long): List<HardeningRecord> =
        groupRows(queries.selectRecentRecords(limit).executeAsList().map { it.toRaw() })

    /** 栏目分页查询（SQL WHERE/LIKE + LIMIT/OFFSET，不全量加载）。 */
    fun queryRecords(query: HardeningQuery): List<HardeningRecord> {
        // 契约：statuses 为空表示只看已加固
        val statuses = query.statuses.ifEmpty { setOf(HardeningStatus.PROTECTED) }
        fun flag(status: HardeningStatus) = if (status in statuses) 1L else 0L
        return groupRows(
            queries.queryRecordsPage(
                includeProtected = flag(HardeningStatus.PROTECTED),
                includeFake = flag(HardeningStatus.FAKE),
                includeNoneDetected = flag(HardeningStatus.NONE_DETECTED),
                includeUnknown = flag(HardeningStatus.UNKNOWN),
                vendor = query.vendor,
                channel = query.source?.token,
                keyword = escapeLike(query.keyword.trim()),
                limit = query.limit.coerceIn(1, 500).toLong(),
                offset = query.offset.coerceAtLeast(0).toLong(),
            ).executeAsList().map { it.toRaw() },
        )
    }

    /** 导出分页。 */
    fun recordsPage(onlyProtected: Boolean, limit: Long, offset: Long): List<HardeningRecord> =
        groupRows(
            queries.selectRecordsPage(onlyProtected = if (onlyProtected) 1L else 0L, limit = limit, offset = offset)
                .executeAsList().map { it.toRaw() },
        )

    fun countRecords(): Long = queries.countRecords().executeAsOne()

    fun stats(): HardeningStats {
        val row = queries.recordStats().executeAsOne()
        return HardeningStats(
            identified = row.identified ?: 0L,
            protectedCount = row.protected_count ?: 0L,
            vendorCount = row.vendor_count,
        )
    }

    fun vendorCounts(): List<Pair<String, Long>> =
        queries.vendorCounts().executeAsList()
            .mapNotNull { row -> row.vendor?.let { it to row.cnt } }

    fun clearAll() {
        database.transaction {
            queries.deleteAllTasks()
            // evidence 外键级联删除
            queries.deleteAllRecords()
        }
    }

    // ---- 扫描队列 ----

    fun upsertTask(
        key: HardeningKey,
        category: String,
        priority: Long,
        kind: String,
        payload: String,
        manual: Boolean,
        now: Long,
    ) {
        queries.upsertTask(
            key.channel,
            key.packageName,
            key.versionCode,
            category,
            priority,
            kind,
            payload,
            if (manual) 1L else 0L,
            now,
            now,
        )
    }

    fun taskByKey(key: HardeningKey): Scan_task? =
        queries.selectTaskByKey(key.channel, key.packageName, key.versionCode)
            .executeAsOneOrNull()

    /** 待调度候选：优先级降序、同级 FIFO（created_at 升序）。 */
    fun pendingCandidates(now: Long, limit: Long): List<Scan_task> =
        queries.selectPendingCandidates(now, limit).executeAsList()

    fun earliestRetryAt(now: Long): Long? =
        queries.selectEarliestRetryAt(now).executeAsOneOrNull()?.earliest

    /** 抢占任务；返回 false 表示已被别的调度拿走/状态已变。 */
    fun markTaskRunning(id: Long, now: Long): Boolean =
        queries.markTaskRunning(now, id).value > 0L

    fun markTaskDone(id: Long, now: Long) {
        queries.markTaskDone(now, id)
    }

    fun markTaskFailed(id: Long, reason: String, now: Long) {
        queries.markTaskFailed(reason, now, id)
    }

    fun markTaskRetry(id: Long, attempts: Long, nextRetryAt: Long, reason: String, now: Long) {
        queries.markTaskRetry(attempts, nextRetryAt, reason, now, id)
    }

    fun deferTask(id: Long, nextRetryAt: Long, now: Long) {
        queries.deferTask(nextRetryAt, now, id)
    }

    /** 进程重启回收 running 任务为 pending。 */
    fun recoverRunningTasks(now: Long) {
        queries.recoverRunningTasks(now)
    }

    fun taskStateCounts(): Map<String, Long> =
        queries.taskStateCounts().executeAsList().associate { it.state to it.cnt }

    fun pendingTaskCount(): Long = queries.countPendingTasks().executeAsOne()

    /** 背压丢弃：删最多 [limit] 条优先级不高于 [maxPriority] 的非手动 pending 任务。 */
    fun deleteLowPriorityPending(limit: Long, maxPriority: Long) {
        queries.deleteLowPriorityPending(maxPriority, limit)
    }

    fun cleanupFinishedTasks(before: Long) {
        queries.cleanupFinishedTasks(before)
    }

    fun deleteAllTasks() {
        queries.deleteAllTasks()
    }

    // ---- 行映射 ----

    private fun groupRows(rows: List<RawHardeningRow>): List<HardeningRecord> {
        val grouped = LinkedHashMap<Long, Pair<RawHardeningRow, MutableList<String>>>()
        for (row in rows) {
            val entry = grouped.getOrPut(row.id) { row to mutableListOf() }
            row.evidenceText?.let { entry.second += it }
        }
        return grouped.values.map { (row, evidence) ->
            HardeningRecord(
                packageName = row.packageName,
                versionCode = row.versionCode,
                versionName = row.versionName,
                apkSize = row.apkSize,
                apkMd5 = row.apkMd5,
                apkSha256 = row.apkSha256,
                status = runCatching { HardeningStatus.valueOf(row.status) }
                    .getOrDefault(HardeningStatus.UNKNOWN),
                vendor = row.vendor,
                evidence = evidence,
                method = runCatching { HardeningMethod.valueOf(row.method) }
                    .getOrDefault(HardeningMethod.IMPORTED),
                source = AppSource.fromToken(row.channel),
                appName = row.appName,
                icon = row.icon,
                ruleVersion = row.ruleVersion.toInt(),
                scannedAt = row.scannedAt,
                conflict = row.conflict != 0L,
                fakeCheckDone = row.fakeCheckDone != 0L,
                appId = row.appId,
                openLink = row.openLink,
            )
        }
    }

    private fun evidenceKind(evidence: String): String = when {
        evidence.startsWith("L") && evidence.endsWith(";") -> "class"
        '/' in evidence || evidence.endsWith(".so") -> "file"
        else -> "note"
    }

    private fun escapeLike(keyword: String): String = buildString {
        for (char in keyword) {
            if (char == '!' || char == '%' || char == '_') append('!')
            append(char)
        }
    }
}

// 各 join 查询行结构相同，逐个转 RawRecord（生成类名随查询名）。

private fun top.app.market.data.hardening.db.SelectRecordByKey.toRaw() = RawHardeningRow(
    id, channel, package_name, version_code, version_name, apk_size, apk_sha256,
    status, vendor, method, app_name, icon, rule_version, scanned_at, conflict,
    fake_check_done, app_id, open_link, apk_md5, evidence_text,
)

private fun top.app.market.data.hardening.db.SelectLatestRecordByChannelPackage.toRaw() = RawHardeningRow(
    id, channel, package_name, version_code, version_name, apk_size, apk_sha256,
    status, vendor, method, app_name, icon, rule_version, scanned_at, conflict,
    fake_check_done, app_id, open_link, apk_md5, evidence_text,
)

private fun top.app.market.data.hardening.db.SelectRecentRecords.toRaw() = RawHardeningRow(
    id, channel, package_name, version_code, version_name, apk_size, apk_sha256,
    status, vendor, method, app_name, icon, rule_version, scanned_at, conflict,
    fake_check_done, app_id, open_link, apk_md5, evidence_text,
)

private fun top.app.market.data.hardening.db.QueryRecordsPage.toRaw() = RawHardeningRow(
    id, channel, package_name, version_code, version_name, apk_size, apk_sha256,
    status, vendor, method, app_name, icon, rule_version, scanned_at, conflict,
    fake_check_done, app_id, open_link, apk_md5, evidence_text,
)

private fun top.app.market.data.hardening.db.SelectRecordsPage.toRaw() = RawHardeningRow(
    id, channel, package_name, version_code, version_name, apk_size, apk_sha256,
    status, vendor, method, app_name, icon, rule_version, scanned_at, conflict,
    fake_check_done, app_id, open_link, apk_md5, evidence_text,
)

/** join 证据查询的中间行（一条记录多行，groupRows 按 id 合并证据）。 */
private data class RawHardeningRow(
    val id: Long,
    val channel: String,
    val packageName: String,
    val versionCode: Long,
    val versionName: String,
    val apkSize: Long,
    val apkSha256: String?,
    val status: String,
    val vendor: String?,
    val method: String,
    val appName: String,
    val icon: String,
    val ruleVersion: Long,
    val scannedAt: Long,
    val conflict: Long,
    val fakeCheckDone: Long,
    val appId: Long,
    val openLink: String,
    val apkMd5: String?,
    val evidenceText: String?,
)
