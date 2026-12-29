package top.app.market.platform

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.activity.result.ActivityResultLauncher
import androidx.core.content.FileProvider
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlin.coroutines.resume

/**
 * 文件选择 / 分享协调器（仿 [AndroidPermissionCoordinator]）：
 * MainActivity 注册 OpenDocument launcher 后把结果转交这里；
 * 导出把 JSON 写到 cache/hardening/ 再经 FileProvider 拉起分享面板。
 */
class AndroidFileCoordinator(private val context: Context) {
    private var openDocumentLauncher: ActivityResultLauncher<Array<String>>? = null
    private var pendingPick: ((String?) -> Unit)? = null

    fun registerOpenDocument(launcher: ActivityResultLauncher<Array<String>>) {
        openDocumentLauncher = launcher
    }

    fun unregisterOpenDocument(launcher: ActivityResultLauncher<Array<String>>) {
        if (openDocumentLauncher === launcher) {
            openDocumentLauncher = null
            pendingPick?.invoke(null)
            pendingPick = null
        }
    }

    fun dispatchOpenDocumentResult(uri: Uri?) {
        val callback = pendingPick
        pendingPick = null
        if (uri == null) {
            callback?.invoke(null)
            return
        }
        Thread {
            val text = runCatching {
                context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
            }.getOrNull()
            callback?.invoke(text)
        }.start()
    }

    suspend fun pickTextFile(): String? {
        val launcher = openDocumentLauncher ?: return null
        if (pendingPick != null) return null
        return suspendCancellableCoroutine { continuation ->
            pendingPick = { text ->
                if (continuation.isActive) continuation.resume(text)
            }
            continuation.invokeOnCancellation { pendingPick = null }
            val launched = runCatching {
                launcher.launch(arrayOf("application/json", "text/plain", "*/*"))
            }.isSuccess
            if (!launched) {
                pendingPick = null
                if (continuation.isActive) continuation.resume(null)
            }
        }
    }

    suspend fun saveTextFile(fileName: String, content: String): Boolean =
        withContext(Dispatchers.IO) {
            runCatching {
                val dir = File(context.cacheDir, "hardening").apply { mkdirs() }
                val file = File(dir, fileName)
                file.writeText(content)
                val uri = FileProvider.getUriForFile(
                    context,
                    "${context.packageName}.fileprovider",
                    file,
                )
                val send = Intent(Intent.ACTION_SEND)
                    .setType("application/json")
                    .putExtra(Intent.EXTRA_STREAM, uri)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                val chooser = Intent.createChooser(send, null)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
                context.startActivity(chooser)
                true
            }.getOrDefault(false)
        }
}
