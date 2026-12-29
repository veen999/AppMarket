package top.app.market.data.repository

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.http.isSuccess
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import top.app.market.domain.exception.MarketException
import top.app.market.domain.model.update.AppReleaseInfo
import top.app.market.domain.repository.AppUpdateRepository

@Serializable
private data class GitHubReleaseDto(
    @SerialName("tag_name") val tagName: String? = null,
    val body: String? = null,
    @SerialName("html_url") val htmlUrl: String? = null,
    val assets: List<GitHubAssetDto>? = null,
)

@Serializable
private data class GitHubAssetDto(
    val name: String? = null,
    @SerialName("browser_download_url") val browserDownloadUrl: String? = null,
)

class AppUpdateRepositoryImpl(
    private val client: HttpClient,
    private val json: Json,
) : AppUpdateRepository {

    override suspend fun checkForUpdate(currentVersionName: String): AppReleaseInfo? = withContext(Dispatchers.IO) {
        // 直连 api.github.com 失败时走镜像兜底（与下载链接同一镜像），
        // 否则国内网络点检查更新只会报失败。
        var bodyText: String? = null
        var lastError: String? = null
        for (url in listOf(GITHUB_API_URL, "$MIRROR_PREFIX$GITHUB_API_URL")) {
            try {
                val response = client.get(url) {
                    header("Accept", "application/vnd.github+json")
                    header("User-Agent", "AppMarket-App")
                }
                if (response.status.isSuccess()) {
                    bodyText = response.bodyAsText()
                    break
                }
                lastError = "GitHub API HTTP ${response.status.value}"
            } catch (e: Exception) {
                lastError = e.message ?: e::class.simpleName
            }
        }
        val bodyTextOrThrow = bodyText ?: throw MarketException(lastError ?: "GitHub API 请求失败")
        val releaseDto = json.decodeFromString<GitHubReleaseDto>(bodyTextOrThrow)

        val tagName = releaseDto.tagName.orEmpty()
        val cleanRemoteVersion = tagName.trimStart('v', 'V')
        val cleanLocalVersion = currentVersionName.trimStart('v', 'V')

        if (cleanRemoteVersion.isBlank() || !isNewerVersion(cleanRemoteVersion, cleanLocalVersion)) {
            return@withContext null
        }

        val htmlUrl = releaseDto.htmlUrl.orEmpty()
        var apkUrl = htmlUrl
        val assets = releaseDto.assets
        if (assets != null) {
            for (asset in assets) {
                val name = asset.name.orEmpty()
                if (name.endsWith(".apk", ignoreCase = true)) {
                    val downloadUrl = asset.browserDownloadUrl
                    if (!downloadUrl.isNullOrBlank()) {
                        apkUrl = downloadUrl
                        break
                    }
                }
            }
        }

        val mirrorDownloadUrl = if (apkUrl.startsWith("http://") || apkUrl.startsWith("https://")) {
            "$MIRROR_PREFIX$apkUrl"
        } else {
            apkUrl
        }

        AppReleaseInfo(
            versionName = cleanRemoteVersion,
            releaseNotes = releaseDto.body.orEmpty(),
            downloadUrl = apkUrl,
            mirrorDownloadUrl = mirrorDownloadUrl,
            htmlUrl = htmlUrl,
        )
    }

    companion object {
        private const val GITHUB_API_URL = "https://api.github.com/repos/veen999/AppMarket/releases/latest"
        private const val MIRROR_PREFIX = "https://gh-proxy.com/"

        internal fun isNewerVersion(remote: String, local: String): Boolean {
            // tag 形如 v2.4.2-hardening.281：后缀是构建号不是版本段，
            // 不剥掉会把 281 当第四段，误报有新版（更新到自己）。
            val remoteParts = remote.trimStart('v', 'V').substringBefore('-').split(".").mapNotNull { part ->
                part.takeWhile { it.isDigit() }.toIntOrNull()
            }
            val localParts = local.trimStart('v', 'V').split(".").mapNotNull { part ->
                part.takeWhile { it.isDigit() }.toIntOrNull()
            }
            val maxLength = maxOf(remoteParts.size, localParts.size)
            for (i in 0 until maxLength) {
                val r = remoteParts.getOrElse(i) { 0 }
                val l = localParts.getOrElse(i) { 0 }
                if (r > l) return true
                if (r < l) return false
            }
            return false
        }
    }
}
