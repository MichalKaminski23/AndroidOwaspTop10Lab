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
    }

    flavorDimensions += "security"

    productFlavors {
        create("vulnerable") {
            dimension = "security"
            applicationIdSuffix = ".vulnerable"
            versionNameSuffix = "-vulnerable"
            //buildConfigField("String", "BASE_URL", "\"http://127.0.0.1:8000\"")
            buildConfigField("String", "BASE_URL", "\"http://127.0.0.1:8000\"")
        }
        create("secure") {
            dimension = "security"
            applicationIdSuffix = ".secure"
            versionNameSuffix = "-secure"
            buildConfigField("String", "BASE_URL", "\"https://127.0.0.1:8443\"")
            //buildConfigField("String", "BASE_URL", "\"https://192.168.1.24:8443\"")
        }
    }

    buildTypes {
        release {
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**")
            }
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            ) // to jest do magisterki bardzo potrzebne po apk optymalizuje
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

androidComponents {
    onVariants { variant ->
        if (variant.flavorName == "vulnerable") {
            project.tasks.named("preBuild").configure {
                dependsOn("setupAdbReverseHttp")
            }
        } else if (variant.flavorName == "secure") {
            project.tasks.named("preBuild").configure {
                dependsOn("setupAdbReverseHttps")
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

    implementation(libs.okhttp)
    implementation(libs.kotlinx.coroutines.android)
}

tasks.register<Exec>("setupAdbReverseHttp") {
    description = "Sets up ADB reverse port forwarding for HTTP (port 8000)"
    val sdkDirectory = androidComponents.sdkComponents.sdkDirectory.get().asFile
    val adbExecutable = File(sdkDirectory, "platform-tools/adb.exe")

    commandLine(
        "cmd",
        "/c",
        "${adbExecutable.absolutePath} wait-for-device && ${adbExecutable.absolutePath} reverse tcp:8000 tcp:8000"
    )

    isIgnoreExitValue = true
    outputs.upToDateWhen { false }
}

tasks.register<Exec>("setupAdbReverseHttps") {
    description =
        "Sets up ADB reverse port forwarding for HTTPS (port 8443) to allow the Android emulator to communicate with the backend server running on the host machine."
    val sdkDirectory = androidComponents
        .sdkComponents
        .sdkDirectory
        .get()
        .asFile

    val adbExecutable = File(sdkDirectory, "platform-tools/adb.exe")

    commandLine(
        "cmd",
        "/c",
        "${adbExecutable.absolutePath} wait-for-device && ${adbExecutable.absolutePath} reverse tcp:8443 tcp:8443"
    )

    isIgnoreExitValue = true
    outputs.upToDateWhen { false }
}