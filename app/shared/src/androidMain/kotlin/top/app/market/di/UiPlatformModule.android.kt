package top.app.market.di

import top.app.market.platform.AndroidFileCoordinator
import top.app.market.platform.AndroidPermissionCoordinator
import top.app.market.platform.AndroidUiPlatform
import top.app.market.platform.UiPlatform
import org.koin.core.module.dsl.bind
import org.koin.core.module.dsl.singleOf
import org.koin.dsl.module

actual val uiPlatformModule = module {
    singleOf(::AndroidPermissionCoordinator)
    singleOf(::AndroidFileCoordinator)
    singleOf(::AndroidUiPlatform) { bind<UiPlatform>() }
}
