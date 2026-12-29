package top.app.market.data.hardening

import top.app.market.domain.hardening.HardeningDetector
import top.app.market.domain.hardening.HardeningMethod
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningStatus
import top.app.market.domain.hardening.normalizedApkMd5
import top.app.market.domain.hardening.normalizedApkSha256
import top.app.market.domain.model.market.AppSource
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * 识别记录 JSON 编解码（手写 JsonElement，与仓库现有 Store 惯例一致，零新依赖）。
 * 导出格式 appmarket-hardening v1，见开发文档 §5；本地存储复用同一记录结构。
 */
internal object HardeningJson {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val prettyJson = Json { ignoreUnknownKeys = true; prettyPrint = true }

    fun encodeRecords(records: Collection<HardeningRecord>): String =
        json.encodeToString(
            JsonArray.serializer(),
            buildJsonArray { records.forEach { add(recordToJson(it)) } },
        )

    fun decodeRecords(raw: String?): List<HardeningRecord> {
        if (raw.isNullOrBlank()) return emptyList()
        val array = runCatching { json.parseToJsonElement(raw).jsonArray }.getOrNull()
            ?: return emptyList()
        return array.mapNotNull { element ->
            (element as? JsonObject)?.let { recordFromJson(it, defaultMethod = null) }
        }
    }

    fun encodeExport(records: Collection<HardeningRecord>, exportedAt: Long): String =
        prettyJson.encodeToString(
            JsonObject.serializer(),
            buildJsonObject {
                put("format", "appmarket-hardening")
                put("version", 1)
                put("exportedAt", exportedAt)
                put("ruleVersion", HardeningDetector.RULE_VERSION)
                putJsonArray("records") { records.forEach { add(recordToJson(it)) } }
            },
        )

    /** 解析导入文件；格式非法抛 IllegalArgumentException（整单拒绝）。 */
    fun decodeImport(raw: String): List<HardeningRecord> {
        val root = runCatching { json.parseToJsonElement(raw).jsonObject }.getOrElse {
            throw IllegalArgumentException("不是有效的 JSON 文件")
        }
        val format = root["format"]?.jsonPrimitive?.contentOrNull
        if (format != "appmarket-hardening") {
            throw IllegalArgumentException("不是 AppMarket 加固识别库文件（format=$format）")
        }
        val version = root["version"]?.jsonPrimitive?.longOrNull ?: 0L
        if (version != 1L) throw IllegalArgumentException("不支持的识别库版本：$version")
        val array = root["records"] as? JsonArray
            ?: throw IllegalArgumentException("识别库缺少 records 数组")
        return array.map { element ->
            val obj = element as? JsonObject
                ?: throw IllegalArgumentException("records 中存在非对象条目")
            recordFromJson(obj, defaultMethod = HardeningMethod.IMPORTED)
                ?: throw IllegalArgumentException("records 中存在缺少 packageName/versionCode 的条目")
        }
    }

    private fun recordToJson(record: HardeningRecord): JsonObject = buildJsonObject {
        put("packageName", record.packageName)
        put("versionCode", record.versionCode)
        put("versionName", record.versionName)
        put("apkSize", record.apkSize)
        record.apkMd5?.let { put("apkMd5", it) }
        record.apkSha256?.let { put("apkSha256", it) }
        put("status", record.status.name)
        record.vendor?.let { put("vendor", it) }
        putJsonArray("evidence") { record.evidence.forEach { add(JsonPrimitive(it)) } }
        put("method", record.method.name)
        record.source?.let { put("source", it.token) }
        put("appName", record.appName)
        put("icon", record.icon)
        put("ruleVersion", record.ruleVersion)
        put("scannedAt", record.scannedAt)
        if (record.conflict) put("conflict", true)
        put("fakeCheckDone", record.fakeCheckDone)
        if (record.appId > 0L) put("appId", record.appId)
        if (record.openLink.isNotBlank()) put("openLink", record.openLink)
    }

    private fun recordFromJson(
        obj: JsonObject,
        defaultMethod: HardeningMethod?,
    ): HardeningRecord? {
        fun str(key: String): String? = obj[key]?.jsonPrimitive?.contentOrNull
        fun long(key: String): Long? = obj[key]?.jsonPrimitive?.longOrNull
        val packageName = str("packageName")?.takeIf { it.isNotBlank() } ?: return null
        val versionCode = long("versionCode") ?: return null
        val status = runCatching {
            HardeningStatus.valueOf(str("status") ?: HardeningStatus.UNKNOWN.name)
        }.getOrDefault(HardeningStatus.UNKNOWN)
        // 导入记录的可信度封顶为 IMPORTED，防止伪造 LOCAL 覆盖本地实扫
        val parsedMethod = runCatching {
            HardeningMethod.valueOf(str("method") ?: "")
        }.getOrNull()
        val method = if (defaultMethod == HardeningMethod.IMPORTED) {
            HardeningMethod.IMPORTED
        } else {
            parsedMethod ?: HardeningMethod.IMPORTED
        }
        return HardeningRecord(
            packageName = packageName,
            versionCode = versionCode,
            versionName = str("versionName") ?: "",
            apkSize = long("apkSize") ?: 0L,
            // 两字段各自校验长度，不合规丢弃该字段不整单拒绝
            apkMd5 = str("apkMd5").normalizedApkMd5(),
            apkSha256 = str("apkSha256").normalizedApkSha256(),
            status = status,
            vendor = str("vendor"),
            evidence = (obj["evidence"] as? JsonArray)
                ?.mapNotNull { it.jsonPrimitive.contentOrNull } ?: emptyList(),
            method = method,
            source = AppSource.fromToken(str("source")),
            appName = str("appName") ?: "",
            icon = str("icon") ?: "",
            ruleVersion = (long("ruleVersion") ?: HardeningDetector.RULE_VERSION.toLong()).toInt(),
            scannedAt = long("scannedAt") ?: 0L,
            conflict = str("conflict")?.toBooleanStrictOrNull() ?: false,
            fakeCheckDone = str("fakeCheckDone")?.toBooleanStrictOrNull() ?: false,
            // 旧版导出无此二字段，缺省 0/"" 兼容导入
            appId = long("appId") ?: 0L,
            openLink = str("openLink") ?: "",
        )
    }
}
