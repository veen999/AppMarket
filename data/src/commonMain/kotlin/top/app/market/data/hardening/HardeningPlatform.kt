package top.app.market.data.hardening

import top.app.market.domain.hardening.HardeningRecord
import top.app.market.domain.hardening.HardeningVerdict
import top.app.market.domain.model.download.DownloadMeta

/** 当前是否 Wi-Fi（远程扫描「仅 Wi-Fi」开关用）。桌面端恒 true。 */
internal interface HardeningNetworkState {
    fun isWifi(): Boolean
}

/**
 * 已保存安装包的本地扫描（Android 走 MediaStore content uri，桌面端无此概念返回空）。
 * 返回已识别记录，由仓库统一合并落库。
 */
internal interface SavedPackageHardeningScanner {
    suspend fun scanSaved(): List<HardeningRecord>
}

/** 远程 Range 扫描结果：判定 + 实际扫描的 base 包大小。 */
internal data class RemoteHardeningScan(
    val verdict: HardeningVerdict,
    val apkSize: Long,
)

/**
 * 远程 Range 探针（jvmMain 实现）：只取中央目录与候选条目头，不下整包。
 * 失败抛 [HardeningScanException] 并分类，仓库据此重试/熔断/落 UNKNOWN。
 */
internal interface HardeningRemoteScanner {
    suspend fun scan(meta: DownloadMeta): RemoteHardeningScan
}

/** 本地 APK 文件探针（jvmMain RandomAccessFile 实现），读不了返回 null。 */
internal interface HardeningLocalScanner {
    suspend fun scanFile(path: String): HardeningVerdict?
}

/** 扫描失败分类（落 scan_task.fail_reason 与 UNKNOWN 证据，驱动重试/熔断策略）。 */
internal enum class HardeningFailureKind {
    /** 源站拒绝 Range（200/416 等）：确定性失败，不重试，整单 UNKNOWN。 */
    RANGE_REJECTED,

    /** 网络瞬断/超时：可重试。 */
    NETWORK,

    /** 源站限流（429/403）：长退避 + 渠道熔断。 */
    RATE_LIMITED,

    /** 包结构解析失败（非 ZIP/中央目录损坏）：不重试。 */
    PARSE,

    /** 取下载元数据失败（源站协议层）：可重试。 */
    SOURCE_META,
}

internal class HardeningScanException(
    val kind: HardeningFailureKind,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)
