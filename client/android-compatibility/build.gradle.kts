plugins { id("com.android.application") version "8.7.3" }
android {
    namespace = "family.intercom.compatibility"
    compileSdk = 35
    defaultConfig {
        applicationId = "family.intercom.compatibility"
        minSdk = 28
        targetSdk = 35
        versionCode = 1
        versionName = "test-only"
        ndk { abiFilters += listOf("armeabi-v7a", "arm64-v8a") }
    }
    compileOptions {
        isCoreLibraryDesugaringEnabled = true
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging { resources.excludes += setOf("META-INF/versions/**", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA") }
}
dependencies {
    implementation(project(":java"))
    implementation(project(":kotlin"))
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
}
