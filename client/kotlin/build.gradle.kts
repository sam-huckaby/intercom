plugins { kotlin("jvm"); `maven-publish` }
kotlin { jvmToolchain(17); compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_1_8) } }
java { sourceCompatibility = JavaVersion.VERSION_1_8; targetCompatibility = JavaVersion.VERSION_1_8 }
dependencies {
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1")
    implementation("io.github.erdtman:java-json-canonicalization:1.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.java-websocket:Java-WebSocket:1.6.0")
    testImplementation(kotlin("test-junit"))
}
tasks.register<JavaExec>("probe") {
    dependsOn("testClasses")
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("family.intercom.kotlin.ProbeKt")
    args(rootProject.file("protocol/fixtures.json").path, layout.buildDirectory.file("probe.json").get().asFile.path)
}
tasks.register<JavaExec>("integration") {
    dependsOn("testClasses")
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("family.intercom.kotlin.IntegrationProbeKt")
    args(providers.gradleProperty("config").getOrElse(""))
}
publishing { publications { create<MavenPublication>("sdk") { from(components["java"]); artifactId = "intercom-kotlin" } } }
