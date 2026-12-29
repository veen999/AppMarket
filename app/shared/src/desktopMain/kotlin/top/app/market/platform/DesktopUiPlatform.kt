package top.app.market.platform

import java.awt.FileDialog
import java.awt.Frame
import java.awt.Toolkit
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.io.File
import javax.swing.SwingUtilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class DesktopUiPlatform : UiPlatform {
    override val packageInstallationSupported: Boolean = false

    private var lastClipboardText: String? = null

    override suspend fun readNewClipboardText(): String? {
        val text = runCatching {
            val clipboard = Toolkit.getDefaultToolkit().systemClipboard
            if (clipboard.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
                clipboard.getData(DataFlavor.stringFlavor) as? String
            } else {
                null
            }
        }.getOrNull() ?: return null
        if (text == lastClipboardText) return null
        lastClipboardText = text
        return text
    }

    override fun shareText(text: String): ShareResult =
        if (copyToClipboard(text)) ShareResult.Copied else ShareResult.Failed

    override fun copyToClipboard(text: String): Boolean = runCatching {
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(text), null)
        lastClipboardText = text
        true
    }.getOrDefault(false)

    override fun showToast(message: String) {
        println("[toast] $message")
    }

    override fun openAppSettings(): Boolean = false

    override fun openUnknownSourcesSettings(): Boolean = false

    override fun requestInstalledAppsPermission(onResult: (Boolean) -> Unit): Boolean = false

    override fun requestPostNotificationsPermission(onResult: () -> Unit): Boolean {
        onResult()
        return true
    }

    override suspend fun saveImageToPictures(url: String, fileName: String): ImageSaveResult =
        ImageSaveResult.Unsupported

    override suspend fun pickTextFile(): String? = withContext(Dispatchers.IO) {
        val file = showFileDialog(FileDialog.LOAD, null) ?: return@withContext null
        runCatching { file.readText() }.getOrNull()
    }

    override suspend fun saveTextFile(fileName: String, content: String): Boolean =
        withContext(Dispatchers.IO) {
            val file = showFileDialog(FileDialog.SAVE, fileName) ?: return@withContext false
            runCatching { file.writeText(content) }.isSuccess
        }

    /** AWT FileDialog 必须在 EDT 上弹；阻塞等待用户选择。 */
    private fun showFileDialog(mode: Int, suggestedName: String?): File? {
        var result: File? = null
        val show = {
            val dialog = FileDialog(null as Frame?, "", mode)
            if (suggestedName != null) dialog.file = suggestedName
            dialog.isVisible = true
            val directory = dialog.directory
            val name = dialog.file
            result = if (directory != null && name != null) File(directory, name) else null
            dialog.dispose()
        }
        if (SwingUtilities.isEventDispatchThread()) {
            show()
        } else {
            runCatching { SwingUtilities.invokeAndWait(show) }
        }
        return result
    }
}
