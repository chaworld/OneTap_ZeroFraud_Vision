plugins {
    alias(libs.plugins.android.application)
    // AGP 9 內建 Kotlin 編譯,不再套 org.jetbrains.kotlin.android
    alias(libs.plugins.kotlin.compose)
    // AppFunctions 的 compiler 以 KSP 產生 AppFunctionService 與 schema XML
    alias(libs.plugins.ksp)
}

// litertlm-android's precompiled Conversation.kt calls
// "invokestatic kotlinx/coroutines/channels/SendChannel.close$default(...)" directly on the
// SendChannel interface. Only kotlinx-coroutines-core-jvm 1.11.0 and later expose that static
// method on the interface itself; older releases only have it on SendChannel$DefaultImpls, so the
// JNI onDone callback throws NoSuchMethodError and crashes the app after every generated reply.
// androidx.activity would otherwise pull the classpath down to 1.9.0, so force all three artifacts.
configurations.all {
    resolutionStrategy {
        force("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
        force("org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.11.0")
        force("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    }
}

android {
    namespace = "com.example.one_fraud_vision"
    // AppFunctions 1.0.0 要求 compileSdk 37 以上
    compileSdk = 37

    defaultConfig {
        applicationId = "com.example.one_fraud_vision"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        ndk {
            abiFilters += "arm64-v8a"
        }

        // 雲端分析服務(只收遮蔽個資後的文字)。預設網址在 gradle.properties 的 cloudBaseUrl 設定,
        // 或用 -PcloudBaseUrl=https://api.example.com 覆寫;留空則需在 App 設定頁輸入。
        val cloudBaseUrl = (project.findProperty("cloudBaseUrl") as String?).orEmpty()
        buildConfigField("String", "CLOUD_BASE_URL", "\"$cloudBaseUrl\"")
    }

    buildTypes {
        debug {
            // 讓 debug 版也能在 x86_64 模擬器以原生方式跑 LiteRT-LM(CPU);release 只出 arm64。
            ndk { abiFilters += "x86_64" }
        }
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        // WireGuard 函式庫含 Java record:AGP 只在語言層級 >= 14 時替 debug 版開 global synthetics,低於此 D8 會報 Record desugaring 錯誤
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {

    implementation(libs.appcompat)
    implementation(libs.material)
    implementation(libs.activity)

    // Compose(一指視界設計元件庫;版本由 BOM 統一)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.text)
    implementation(libs.compose.foundation)
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
    testImplementation(libs.junit)
    testImplementation(libs.gson)
    androidTestImplementation(libs.ext.junit)
    androidTestImplementation(libs.espresso.core)
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:rules:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")

    // ViewModel
    implementation("androidx.lifecycle:lifecycle-viewmodel:2.8.1")
    implementation(libs.lifecycle.viewmodel.ktx)
    implementation(libs.lifecycle.runtime.ktx)

    // Room
    implementation("androidx.room:room-runtime:2.8.4")
    annotationProcessor("androidx.room:room-compiler:2.8.4")

    // WorkManager
    implementation("androidx.work:work-runtime:2.9.0")

    // ML Kit(barcode-scanning 17.2.0 的 libbarhopper_v3.so 只對齊 4 KB,Android 16 會跳 16 KB 相容性警告;17.3.0 起對齊 16 KB)
    implementation("com.google.mlkit:barcode-scanning:17.3.0")
    implementation("com.google.mlkit:face-detection:16.1.7")
    implementation(libs.mlkit.text.recognition.chinese)
    implementation("androidx.exifinterface:exifinterface:1.3.7")
    // 首頁「掃 QR」:Google code scanner 由 Google Play 服務提供掃描畫面,App 不需要相機權限
    implementation(libs.play.services.code.scanner)
    // VPN 防護:WireGuard 官方 Android 函式庫(GoBackend 自帶 VpnService)
    implementation(libs.wireguard.tunnel)

    // On-device LLM
    implementation(libs.litertlm.android)
    implementation(libs.coroutines.android)
    implementation(libs.gson)
    implementation("androidx.security:security-crypto:1.1.0")

    // AppFunctions:讓 Gemini 等系統助理以語音呼叫「分析螢幕」(Android 16+ 才生效)
    implementation(libs.appfunctions)
    ksp(libs.appfunctions.compiler)
    testImplementation(libs.appfunctions.testing)
}
