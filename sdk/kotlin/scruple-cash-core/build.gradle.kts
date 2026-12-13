plugins {
    id("org.jetbrains.kotlin.jvm")
    `maven-publish`
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
    withSourcesJar()
}

kotlin {
    jvmToolchain(17)
}

sourceSets {
    main {
        kotlin.srcDir("src/generated/kotlin")
    }
}

dependencies {
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.1")
    implementation("net.java.dev.jna:jna:5.15.0")

    testImplementation(kotlin("test"))
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.1")
}

tasks.test {
    useJUnitPlatform()
    // Point JNA at the locally compiled Rust cdylib when running JVM tests.
    val workspaceTargetDebug = rootProject.projectDir.resolve("../../target/debug").canonicalFile
    val workspaceTargetRelease = rootProject.projectDir.resolve("../../target/release").canonicalFile
    val jnaPath = listOf(workspaceTargetRelease, workspaceTargetDebug)
        .filter { it.exists() }
        .joinToString(File.pathSeparator) { it.absolutePath }
    if (jnaPath.isNotEmpty()) {
        systemProperty("jna.library.path", jnaPath)
    }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            artifactId = "scruple-cash-core"
        }
    }
}
