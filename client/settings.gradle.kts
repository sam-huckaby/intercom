pluginManagement { repositories { gradlePluginPortal(); google(); mavenCentral() } }
dependencyResolutionManagement { repositories { google(); mavenCentral() } }
rootProject.name = "intercom-sdk"
include("java", "kotlin")
if (providers.gradleProperty("androidCompatibility").isPresent) include("android-compatibility")
if (providers.gradleProperty("androidApp").isPresent) include("android")
