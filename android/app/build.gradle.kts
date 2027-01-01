import java.io.File
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Persistent local beta keystore (~/.config/papz-mobile/beta-signing.properties, 0600) so sideloaded
// Beta builds upgrade in-place without uninstalling. Public contributors/CI fall back cleanly to debug signing.
val betaSigningPropsFile: File = System.getenv("PAPZ_BETA_KEYSTORE_PROPS")?.let(::File)
    ?: File(System.getProperty("user.home"), ".config/papz-mobile/beta-signing.properties")
val betaSigningProps = Properties().apply {
    if (betaSigningPropsFile.isFile) {
        betaSigningPropsFile.inputStream().use(::load)
    }
}
val hasBetaReleaseKeystore = betaSigningProps.getProperty("storeFile")?.let { File(it).isFile } == true
val hasBetaGoogleServices = file("src/beta/google-services.json").isFile

if (hasBetaGoogleServices) {
    apply(plugin = "com.google.gms.google-services")
}

android {
    namespace = "com.gtfostudios.papzmobile"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.gtfostudios.papzmobile"
        minSdk = 26
        targetSdk = 35
        versionCode = 7
        versionName = "0.1.8"
    }

    signingConfigs {
        if (hasBetaReleaseKeystore) {
            create("betaRelease") {
                storeFile = File(betaSigningProps.getProperty("storeFile"))
                storePassword = betaSigningProps.getProperty("storePassword")
                keyAlias = betaSigningProps.getProperty("keyAlias")
                keyPassword = betaSigningProps.getProperty("keyPassword")
            }
        }
    }

    flavorDimensions += "distribution"
    productFlavors {
        create("beta") {
            dimension = "distribution"
            applicationIdSuffix = ".beta"
            resValue("string", "app_name", "Papz Beta")
            buildConfigField("boolean", "UPDATER_ENABLED", "true")
            buildConfigField("boolean", "FCM_CONFIGURED", hasBetaGoogleServices.toString())
            buildConfigField(
                "String",
                "DEFAULT_UPDATE_FEED_URL",
                "\"https://github.com/gtfostudios/papz-mobile/releases/latest/download/version.json\""
            )
            signingConfig = if (hasBetaReleaseKeystore) {
                signingConfigs.getByName("betaRelease")
            } else {
                signingConfigs.getByName("debug")
            }
        }
        create("play") {
            dimension = "distribution"
            resValue("string", "app_name", "Papz")
            buildConfigField("boolean", "UPDATER_ENABLED", "false")
            buildConfigField("boolean", "FCM_CONFIGURED", "false")
            buildConfigField("String", "DEFAULT_UPDATE_FEED_URL", "\"\"")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            // Keep native .so libraries uncompressed and 16 KB page-aligned inside the APK ZIP.
            useLegacyPackaging = false
        }
    }

    lint {
        // androidx.lifecycle 2.8.6 lint detector crashes against Kotlin 2.4 Analysis API;
        // this app uses StateFlow/Compose exclusively (no LiveData).
        disable += "NullSafeMutableLiveData"
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.fragment:fragment-ktx:1.8.5")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")

    // Pure-JVM QR code matrix generator (zero native libs, zero permissions)
    implementation("com.google.zxing:core:3.5.3")

    // Pin coroutines 1.11.0 to match Kotlin 2.4 bytecode
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")

    val composeBom = platform("androidx.compose:compose-bom:2025.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.compose.ui:ui-tooling-preview")

    // Debug-only Compose QA bridge (ZERO bytecode or manifest entries in release / Play builds).
    debugImplementation(project(":papz-bridge"))

    // Beta-only OTA notifications (FCM push trigger + WorkManager fallback; strictly excluded from `play` flavor).
    "betaImplementation"("androidx.work:work-runtime-ktx:2.10.0")
    "betaImplementation"(platform("com.google.firebase:firebase-bom:33.16.0"))
    "betaImplementation"("com.google.firebase:firebase-messaging")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    testImplementation("org.json:json:20240303")
}

// Keep Google Services processing strictly scoped to the `beta` flavor so `:app:bundlePlayRelease`
// stays 100% Firebase-free even when `src/beta/google-services.json` is present locally.
tasks.configureEach {
    if (name.contains("Play", ignoreCase = true) && name.contains("GoogleServices", ignoreCase = true)) {
        enabled = false
    }
}
