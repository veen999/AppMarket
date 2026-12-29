package top.app.market.domain.hardening

/**
 * MT管理器 v2.26.13 内置加固特征表（逆向解密后照录，顺序即优先级）。
 * patterns 中以 \u0008 开头的是正则（去掉首字符后全匹配），其余为 basename 精确匹配。
 * classPrefixes 为伪加固校验的类前缀白名单；null=无白名单，listOf("")=等效免伪检。
 * 注：AppSealin加固（少 g）、libddog.solibfdog.so（疑似写连）均为 MT 原文。
 */
internal val HardeningRules: List<HardeningRule> = listOf(
    HardeningRule("爱加密企业版", listOf("ijiami.dat", "IJMDal.Data", "libijmDataEncryption.so", "libijm-emulator.so", "WSSECA.jar"), listOf("okhttp3", "com.alibaba.android.arouter")),
    HardeningRule("爱加密", listOf("ijiami.ajm"), listOf("okhttp3", "com.alibaba.android.arouter")),
    HardeningRule("360企业版", listOf("libjiagu_vip.so", "libjiagu_vip_a64.so", "libjiagu_vip_x86.so", "libjiagu_vip_x64.so", "libjg_mc.so"), null),
    HardeningRule("360加固", listOf("libprotectClass.so", "libjiagu.so", "libjiagu_a64.so", "libjiagu_x86.so", "libjiagu_x64.so"), null),
    HardeningRule("腾讯御安全企业版", listOf("dexMethod_00oo1l1l.dat", "libshell-superv.2019.so", "libshell-supervbasic.2019.so"), listOf("com.wrapper.proxyapplication", "com.alibaba.android.arouter")),
    HardeningRule("腾讯御安全", listOf("libtosprotection.armeabi.so", "libtosprotection.armeabi-v7a.so", "libtosprotection.x86.so", "libshell-super.2019.so", "libshell-superbasic.2019.so", "tosversion"), listOf("com.tencent.bugly", "com.tencent.legu", "com.wrapper.proxyapplication", "com.alibaba.android.arouter", "a.a", "a.b.a", "a.c", "a.d", "a.e", "a.f.a", "a.g.a")),
    HardeningRule("腾讯乐固", listOf("libshell.so", "libtup.so", "mix.dex", "mixz.dex", "\u0008libshella-.*\\.so", "\u0008libshellx-.*\\.so"), listOf("com.tencent.bugly", "com.tencent.legu")),
    HardeningRule("梆梆加固", listOf("libsecexe.so", "libsecmain.so", "libSecShell.so"), listOf("androidx.constraintlayout", "com.aograph", "com.alibaba.fastjson", "com.alibaba.sdk.android", "com.google.zxing", "com.google.firebase", "com.secneo.apkwrapper", "com.yanzhenjie.permission")),
    HardeningRule("梆梆加固企业版", listOf("libDexHelper.so", "libDexHelper-x86.so", "libAppGuard.so", "libAppGuard-x86.so"), listOf("")),
    HardeningRule("娜迦加固", listOf("libddog.so", "libedog.so", "libchaosvmp.so", "libddog.solibfdog.so", "libvdog", "libvdog64", "libvdog-x86"), null),
    HardeningRule("通付盾", listOf("libNSaferOnly.so", "libegis.so"), null),
    HardeningRule("阿里聚安全", listOf("aliprotect.dat"), null),
    HardeningRule("阿里加固", listOf("libfakejni.so", "libzuma.so"), null),
    HardeningRule("支付宝加固", listOf("libashield.so"), null),
    HardeningRule("百度加固", listOf("libbaiduprotect.so", "libbuGvmSolxMV.so"), listOf("")),
    HardeningRule("新百度加固", listOf("libsagittarius6.so", "libsagittarius6_x86", "sagittarius6-sec.dex"), listOf("android.support.v4", "androidx", "com.bumptech.glide", "com.bytedance", "com.github.ybq.android.spinkit", "com.google.android.material", "com.google.gson", "com.iflytek", "com.sagittarius.v6", "com.ss.android", "com.tencent", "io.reactivex.rxjava3.disposables", "jp.co.cyberagent.android.gpuimage", "kotlinx.coroutines", "okhttp", "org.apache.commons.compress")),
    HardeningRule("网秦加固", listOf("libnqshield.so"), null),
    HardeningRule("网易易盾", listOf("libnesec", "libnesec64", "libnesec.so", "libunisec.so", "libunisec_x86.so", "libunisec2.so", "libunisec2_x86.so", "nedata.db"), listOf("")),
    HardeningRule("APKProtect", listOf("libAPKProtect.so"), null),
    HardeningRule("DexProtect", listOf("dp.arm-v7.so.dat", "dp.arm.so.dat", "libdexprotector.so"), listOf("")),
    HardeningRule("几维安全", listOf("libkwscmm.so", "libkwscr.so", "libkwslinker.so", "libKwProtectSDK.so", "libKwAppGuardSDK.so", "kwmkadp_arm64-v8a", "kwmkadp_armeabi-v7a", "kiwiguard.lic"), null),
    HardeningRule("顶象加固", listOf("libx3g.so", "libdx-ld.so", "libcsn.so", "libstub000.so", "output-armeabi-v7a.zip", "output-arm64-v8a.zip", "output-x86.zip", "output-x86_64.zip", "\u0008libDXWhiteBoxComm-.*\\.so"), listOf("_se_", "_me_", "_sce_", "com.dingxiang", "com.security")),
    HardeningRule("海云安", listOf("libitsec.so"), null),
    HardeningRule("盛大加固", listOf("libapssec.so"), null),
    HardeningRule("瑞星加固", listOf("librsprotect.so"), null),
    HardeningRule("UU安全", listOf("libuusafe.jar.so", "libuusafe.so", "libuusafeempty.so"), null),
    HardeningRule("中国移动加固", listOf("mogosec_classes", "libcmvmp.so", "libmogosecurity.so"), null),
    HardeningRule("珊瑚灵御", listOf("libreincp.so", "libreincp_x86.so"), null),
    HardeningRule("蛮犀加固", listOf("mxsafe.data", "mxsafe.jar", "libmanxi.so", "libmxldd.so", "libmxacc.so"), null),
    HardeningRule("深思数盾", listOf("kqkticwjgzy_a32.so", "kqkticwjgzy_a64.so", "kqkticwjgzy_x86.so", "kqkticwjgzy_x64.so"), null),
    HardeningRule("Arm加固", listOf("libArmEpicVm.so", "libarm_protect.so"), null),
    HardeningRule("OPPO加固", listOf("libomas.so"), listOf("")),
    HardeningRule("Google加固", listOf("libpairipcore.so"), listOf("")),
    HardeningRule("启明星辰", listOf("libvenustech.so", "libvenSec.so"), null),
    HardeningRule("AppShield", listOf("libahope.so"), null),
    HardeningRule("AppSealin加固", listOf("libcovault-appsec.so", "libcovault.so"), listOf("")),
    HardeningRule("Nesun加固", listOf("libzprotect.so"), null),
    HardeningRule("Epic加固", listOf("Epic.vmp", "libEP_arm.so", "libEP_arm64.so", "libEP_x86.so", "libEP_x86_64.so"), null),
    HardeningRule("Epic V3加固", listOf("libEpicVm.so"), listOf("")),
    HardeningRule("ShadowSafety", listOf("libShadowSafetyProtect.so", "libShadowSafetyProtect_a64.so"), listOf("")),
    HardeningRule("影安", listOf("libabcdProtect.so", "libabcdProtect_a64.so"), listOf("")),
    HardeningRule("影联加固", listOf("libylshell.so"), listOf("")),
    HardeningRule("扬帆安全", listOf("libyfboot.so"), listOf("")),
    HardeningRule("雪霁遥加固", listOf("libxuejiy.so"), listOf("")),
)
