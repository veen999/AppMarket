package top.app.market.platform

interface UiPlatform {
    val packageInstallationSupported: Boolean
    fun showToast(message: String)
    fun openAppSettings(): Boolean
    fun openUnknownSourcesSettings(): Boolean
    fun openInOtherAppStore(packageName: String): Boolean = false
    fun requestInstalledAppsPermission(onResult: (Boolean) -> Unit): Boolean
    fun requestPostNotificationsPermission(onResult: () -> Unit): Boolean
    suspend fun saveImageToPictures(url: String, fileName: String): ImageSaveResult

    /** 分享一段文本：移动端拉起系统分享面板，桌面端复制到剪贴板。 */
    fun shareText(text: String): ShareResult = ShareResult.Unsupported

    /** 复制文本到系统剪贴板；支持时返回 true。 */
    fun copyToClipboard(text: String): Boolean = false

    /** 触发系统卸载应用界面；无法拉起时返回 false。 */
    fun uninstallApp(packageName: String): Boolean = false

    /** 读取剪贴板文本；剪贴板自上次读取后没有变化时返回 null，避免重复读取（Android 每次读取会提示用户）。 */
    suspend fun readNewClipboardText(): String? = null

    /**
     * 弹出系统文件选择器选一个文本文件并返回其内容（加固识别库导入）。
     * 用户取消或平台不支持时返回 null。
     */
    suspend fun pickTextFile(): String? = null

    /**
     * 把文本保存/分享为文件（加固识别库导出）：Android 走 FileProvider 分享面板，
     * Desktop 走保存文件对话框。成功返回 true。
     */
    suspend fun saveTextFile(fileName: String, content: String): Boolean = false
}
