plugins { `java-library`; `maven-publish` }
java { toolchain { languageVersion.set(JavaLanguageVersion.of(17)) }; withSourcesJar() }
tasks.withType<JavaCompile>().configureEach { options.release.set(8) }
dependencies {
    api("com.google.code.gson:gson:2.13.2")
    implementation("io.github.erdtman:java-json-canonicalization:1.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.java-websocket:Java-WebSocket:1.6.0")
    testImplementation("junit:junit:4.13.2")
}
tasks.register<JavaExec>("probe") {
    dependsOn("testClasses")
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("family.intercom.Probe")
    args(rootProject.file("protocol/fixtures.json").path, layout.buildDirectory.file("probe.json").get().asFile.path)
}
tasks.register<JavaExec>("integration") {
    dependsOn("testClasses")
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass.set("family.intercom.IntegrationProbe")
    args(providers.gradleProperty("config").getOrElse(""))
}
publishing { publications { create<MavenPublication>("sdk") { from(components["java"]); artifactId = "intercom-java" } } }
