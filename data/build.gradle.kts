plugins {
    alias(libs.plugins.androidKotlinMultiplatformLibrary)
    alias(libs.plugins.kotlinMultiplatform)
    alias(libs.plugins.sqldelight)
}

// 加固识别库：SQLDelight SQLite（记录/证据/扫描队列三表），JSON 仅作导入导出。
sqldelight {
    databases {
        create("HardeningDatabase") {
            packageName.set("top.app.market.data.hardening.db")
            dialect(libs.sqldelight.dialect)
        }
    }
}

kotlin {
    val targetJvm = org.jetbrains.kotlin.gradle.dsl.JvmTarget.fromTarget(
        ProjectConfig.JVM_TARGET.toString(),
    )

    android {
        compileSdk { version = release(ProjectConfig.Android.COMPILE_SDK) }
        minSdk = ProjectConfig.Android.MIN_SDK
        namespace = "${ProjectConfig.PACKAGE_NAME}.data"
        compilerOptions {
            jvmTarget.set(targetJvm)
        }
    }

    jvm("desktop") {
        compilerOptions {
            jvmTarget.set(targetJvm)
            freeCompilerArgs.add("-Xjdk-release=${ProjectConfig.JVM_TARGET}")
        }
    }

    sourceSets {
        val jvmMain = create("jvmMain") {
            dependsOn(commonMain.get())
        }
        commonMain.dependencies {
            implementation(projects.domain)
            implementation(libs.koin.core)
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.kotlinx.datetime)
            implementation(libs.kotlinx.serialization.json)
            implementation(libs.ktor.client.core)
            implementation(libs.ktor.client.cio)
            implementation(libs.sqldelight.runtime)
        }
        androidMain {
            dependsOn(jvmMain)
            dependencies {
                implementation(libs.androidx.datastore.preferences)
                implementation(libs.hiddenapibypass)
                implementation(libs.rikka.shizuku.api)
                implementation(libs.rikka.shizuku.provider)
                implementation(libs.ktor.client.okhttp)
                implementation(libs.sqldelight.android.driver)
            }
        }
        named("desktopMain") {
            dependsOn(jvmMain)
            dependencies {
                implementation(libs.sqldelight.sqlite.driver)
            }
        }
        named("desktopTest").dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
