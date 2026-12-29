package top.app.market.data.hardening

import top.app.market.domain.model.market.AppSource
import top.app.market.domain.model.market.HistoricalVersion
import top.app.market.domain.model.market.MarketAppInfo
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/**
 * scan_task.payload 编解码：持久化队列重启后要能重建扫描对象，
 * 只存扫描必需字段（应用快照/历史版本），手写 JsonElement 与仓库惯例一致。
 */
internal object HardeningTaskPayload {

    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    fun encodeApp(app: MarketAppInfo): String = json.encodeToString(
        JsonObject.serializer(),
        buildJsonObject {
            put("appId", app.appId)
            put("packageName", app.packageName)
            put("displayName", app.displayName)
            put("publisherName", app.publisherName)
            put("versionName", app.versionName)
            put("versionCode", app.versionCode)
            put("icon", app.icon)
            put("apkSize", app.apkSize)
            put("source", app.source.token)
            put("openLink", app.openLink)
        },
    )

    fun decodeApp(raw: String): MarketAppInfo? {
        val obj = parse(raw) ?: return null
        val packageName = obj.str("packageName")?.takeIf { it.isNotBlank() } ?: return null
        return MarketAppInfo(
            appId = obj.long("appId") ?: 0L,
            packageName = packageName,
            displayName = obj.str("displayName") ?: "",
            publisherName = obj.str("publisherName") ?: "",
            versionName = obj.str("versionName") ?: "",
            versionCode = obj.long("versionCode") ?: 0L,
            icon = obj.str("icon") ?: "",
            apkSize = obj.long("apkSize") ?: 0L,
            ratingScore = 0.0,
            source = AppSource.fromToken(obj.str("source")) ?: AppSource.XIAOMI,
            openLink = obj.str("openLink") ?: "",
        )
    }

    fun encodeHistorical(version: HistoricalVersion): String = json.encodeToString(
        JsonObject.serializer(),
        buildJsonObject {
            put("appId", version.appId)
            put("packageName", version.packageName)
            put("displayName", version.displayName)
            put("icon", version.icon)
            put("versionId", version.versionId)
            put("versionName", version.versionName)
            put("versionCode", version.versionCode)
            put("minSdkVersion", version.minSdkVersion.toLong())
            put("downloadUrl", version.downloadUrl)
            put("size", version.size)
            put("createdAt", version.createdAt)
            put("updatedAt", version.updatedAt)
        },
    )

    fun decodeHistorical(raw: String): HistoricalVersion? {
        val obj = parse(raw) ?: return null
        val packageName = obj.str("packageName")?.takeIf { it.isNotBlank() } ?: return null
        return HistoricalVersion(
            appId = obj.long("appId") ?: 0L,
            packageName = packageName,
            displayName = obj.str("displayName") ?: "",
            icon = obj.str("icon") ?: "",
            versionId = obj.long("versionId") ?: 0L,
            versionName = obj.str("versionName") ?: "",
            versionCode = obj.long("versionCode") ?: 0L,
            minSdkVersion = (obj.long("minSdkVersion") ?: 0L).toInt(),
            downloadUrl = obj.str("downloadUrl") ?: "",
            size = obj.long("size") ?: 0L,
            createdAt = obj.long("createdAt") ?: 0L,
            updatedAt = obj.long("updatedAt") ?: 0L,
        )
    }

    private fun parse(raw: String): JsonObject? =
        runCatching { json.parseToJsonElement(raw).jsonObject }.getOrNull()

    private fun JsonObject.str(key: String): String? = this[key]?.jsonPrimitive?.contentOrNull

    private fun JsonObject.long(key: String): Long? = this[key]?.jsonPrimitive?.longOrNull
}
