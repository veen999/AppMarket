package top.app.market.data.hardening

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import androidx.sqlite.db.SupportSQLiteDatabase
import app.cash.sqldelight.db.SqlDriver
import app.cash.sqldelight.driver.android.AndroidSqliteDriver
import top.app.market.data.hardening.db.HardeningDatabase
import top.app.market.data.install.storage.MediaStorePackageStore
import top.app.market.domain.hardening.HardeningDetector
import top.app.market.domain.hardening.HardeningMethod
import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import kotlin.time.Clock

/** Android 加固库 driver：WAL + foreign_keys，迁移走 SQLDelight schema（禁止 destructive）。 */
internal fun createAndroidHardeningDriver(context: Context): SqlDriver =
    AndroidSqliteDriver(
        schema = HardeningDatabase.Schema,
        context = context,
        name = "hardening.db",
        callback = object : AndroidSqliteDriver.Callback(HardeningDatabase.Schema) {
            override fun onConfigure(db: SupportSQLiteDatabase) {
                super.onConfigure(db)
                db.setForeignKeyConstraintsEnabled(true)
                db.enableWriteAheadLogging()
            }

            override fun onOpen(db: SupportSQLiteDatabase) {
                super.onOpen(db)
                // PRAGMA 返回结果行，Android execSQL 会抛
                // "Queries can be performed using SQLiteDatabase query or rawQuery methods only"，
                // 必须走 query 并消费游标。
                db.query("PRAGMA synchronous=NORMAL").use { it.moveToFirst() }
                db.query("PRAGMA busy_timeout=5000").use { it.moveToFirst() }
            }
        },
    )

/** Android Wi-Fi 状态（以太网视为不限流量，同 Wi-Fi 放行）。 */
internal class AndroidHardeningNetworkState(
    private val context: Context,
) : HardeningNetworkState {
    override fun isWifi(): Boolean {
        val manager = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val network = manager.activeNetwork ?: return false
        val capabilities = manager.getNetworkCapabilities(network) ?: return false
        return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }
}

/**
 * 已保存安装包扫描：MediaStore content uri 经 openFileDescriptor 随机读，
 * file uri 直接 RandomAccessFile；base 识别 fileName=="base.apk" 否则第一个 artifact。
 */
internal class AndroidSavedPackageHardeningScanner(
    private val context: Context,
    private val store: MediaStorePackageStore,
) : SavedPackageHardeningScanner {

    override suspend fun scanSaved(): List<HardeningRecord> = withContext(Dispatchers.IO) {
        val saved = runCatching { store.list() }.getOrDefault(emptyList())
        saved.mapNotNull { pkg ->
            val artifact = pkg.artifacts.firstOrNull { it.fileName == "base.apk" }
                ?: pkg.artifacts.firstOrNull()
                ?: return@mapNotNull null
            val verdict = runCatching { scanArtifact(artifact.uri) }.getOrNull()
            HardeningRecord(
                packageName = pkg.packageName,
                versionCode = pkg.versionCode,
                versionName = pkg.versionName,
                apkSize = artifact.size,
                status = verdict?.status ?: HardeningStatus.UNKNOWN,
                vendor = verdict?.vendor,
                evidence = verdict?.evidence ?: listOf("saved-package-unreadable"),
                method = HardeningMethod.LOCAL,
                source = null,
                appName = pkg.displayName,
                icon = pkg.icon,
                ruleVersion = HardeningDetector.RULE_VERSION,
                scannedAt = Clock.System.now().toEpochMilliseconds(),
                fakeCheckDone = verdict?.fakeCheckDone ?: false,
            )
        }
    }

    private suspend fun scanArtifact(uri: String): top.app.market.domain.hardening.HardeningVerdict? {
        val parsed = Uri.parse(uri)
        return when (parsed.scheme) {
            "content" -> {
                val descriptor = context.contentResolver.openFileDescriptor(parsed, "r")
                    ?: return null
                descriptor.use { pfd ->
                    FileInputStream(pfd.fileDescriptor).use { input ->
                        val probe = LocalApkProbe(ChannelRandomAccessReader(input.channel))
                        if (probe.entries.isEmpty()) null else HardeningDetector.detect(probe)
                    }
                }
            }
            "file", null -> {
                val file = File(parsed.path ?: return null)
                if (!file.isFile) return null
                FileRandomAccessReader(file).use { reader ->
                    val probe = LocalApkProbe(reader)
                    if (probe.entries.isEmpty()) null else HardeningDetector.detect(probe)
                }
            }
            else -> null
        }
    }
}
