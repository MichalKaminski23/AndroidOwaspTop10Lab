plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "pl.polsl.owasplab"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "pl.polsl.owasplab"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        buildConfig = true
        viewBinding = true
    }

    flavorDimensions += "security"

    productFlavors {
        create("vulnerable") {
            dimension = "security"
            applicationIdSuffix = ".vulnerable"
            versionNameSuffix = "-vulnerable"
            buildConfigField("String", "BASE_URL", "\"http://localhost:8000\"") // M5
        }
        create("secure") {
            dimension = "security"
            applicationIdSuffix = ".secure"
            versionNameSuffix = "-secure"
            buildConfigField("String", "BASE_URL", "\"https://localhost:8443\"") // M5
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

// M5
androidComponents {
    onVariants { variant ->
        val variantPreBuild = "pre${variant.name.replaceFirstChar { it.uppercase() }}Build"
        val reverseTask = when (variant.flavorName) {
            "vulnerable" -> "setupAdbReverseHttp"
            "secure" -> "setupAdbReverseHttps"
            else -> null
        }
        if (reverseTask != null) {
            tasks.matching { it.name == variantPreBuild }.configureEach {
                dependsOn(reverseTask)
            }
        }
    }
}

dependencies {
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.constraintlayout)
    implementation(libs.androidx.core.ktx)
    implementation(libs.material)
    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)

    implementation(libs.okhttp) // M5
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.security.crypto) // M9
}

// M5
fun resolveAdbExecutable(): String {
    val sdkDirectory = androidComponents.sdkComponents.sdkDirectory.get().asFile
    val isWindows = System.getProperty("os.name").lowercase().contains("win")
    val adbFileName = if (isWindows) "adb.exe" else "adb"
    return File(sdkDirectory, "platform-tools/$adbFileName").absolutePath
}

tasks.register<Exec>("setupAdbReverseHttp") {
    description = "Sets up ADB reverse port forwarding for HTTP (port 8000)"
    commandLine(resolveAdbExecutable(), "reverse", "tcp:8000", "tcp:8000")
    isIgnoreExitValue = true
    outputs.upToDateWhen { false }
}

// M5
tasks.register<Exec>("setupAdbReverseHttps") {
    description = "Sets up ADB reverse port forwarding for HTTPS (port 8443)"
    commandLine(resolveAdbExecutable(), "reverse", "tcp:8443", "tcp:8443")
    isIgnoreExitValue = true
    outputs.upToDateWhen { false }
}