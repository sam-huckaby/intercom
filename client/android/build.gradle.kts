plugins {
    id("com.android.application")
    kotlin("android")
}
android {
    namespace = "family.intercom.android"
    compileSdk = 35
    defaultConfig {
        applicationId = "com.samhuckaby.intercom"
        minSdk = 28
        targetSdk = 35
        versionCode = providers.gradleProperty("intercomVersionCode").orElse("1").get().toInt().also {
            require(it in 1..2100000000) { "Invalid Intercom version code" }
        }
        versionName = providers.gradleProperty("intercomVersionName").orElse("0.3.0").get().also {
            require(it.matches(Regex("[0-9][0-9A-Za-z.+_-]{0,63}"))) { "Invalid Intercom version name" }
        }
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
        }
        release {
            isDebuggable = false
            // Keep the validated SDK bytecode intact for this first release.
            isMinifyEnabled = false
        }
    }
    compileOptions {
        isCoreLibraryDesugaringEnabled = true
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    packaging { resources.excludes += setOf("META-INF/versions/**", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA") }
    testOptions { unitTests.isReturnDefaultValues = true }
}
dependencies {
    implementation(project(":kotlin"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}
