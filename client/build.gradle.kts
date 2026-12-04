plugins {
    id("com.android.application") version "8.7.3" apply false
    kotlin("jvm") version "2.1.20" apply false
    kotlin("android") version "2.1.20" apply false
}
allprojects {
    group = "family.intercom"
    version = "0.3.0"
    dependencyLocking { lockAllConfigurations() }
}
