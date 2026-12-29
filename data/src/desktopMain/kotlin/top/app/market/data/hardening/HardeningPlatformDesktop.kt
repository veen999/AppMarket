package top.app.market.data.hardening

import app.cash.sqldelight.db.SqlDriver
import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver
import top.app.market.data.hardening.db.HardeningDatabase
import top.app.market.domain.hardening.HardeningRecord
import java.io.File
import java.util.Properties

/**
 * Desktop 加固库 driver：文件落用户目录 ~/.app-market/hardening.db
 * （仿现有 Desktop 配置路径 ~/.app-market/config.properties），WAL + foreign_keys。
 */
internal fun createDesktopHardeningDriver(
    databaseFile: File = File(System.getProperty("user.home"), ".app-market/hardening.db"),
): SqlDriver {
    databaseFile.parentFile?.mkdirs()
    val properties = Properties().apply {
        setProperty("foreign_keys", "true")
        setProperty("journal_mode", "WAL")
        setProperty("synchronous", "NORMAL")
        setProperty("busy_timeout", "5000")
    }
    return JdbcSqliteDriver(
        url = "jdbc:sqlite:${databaseFile.absolutePath}",
        properties = properties,
        schema = HardeningDatabase.Schema,
    )
}

/** 桌面端无流量概念，恒 Wi-Fi。 */
internal class DesktopHardeningNetworkState : HardeningNetworkState {
    override fun isWifi(): Boolean = true
}

/** 桌面端无已保存安装包概念，返回空。 */
internal class DesktopSavedPackageHardeningScanner : SavedPackageHardeningScanner {
    override suspend fun scanSaved(): List<HardeningRecord> = emptyList()
}
