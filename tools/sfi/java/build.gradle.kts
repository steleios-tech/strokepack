plugins {
    `java-library`
}

group = "dev.langsphere"
version = "0.1.0-SNAPSHOT"
description = "Reader for the Sealed Flat Index (SFI v2) format. JDK only, no runtime dependencies."

repositories {
    mavenCentral()
}

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(24)
    }
}

dependencyLocking {
    lockAllConfigurations()
}

dependencies {
    // Test scope only; versions come from gradle/libs.versions.toml (the JUnit BOM).
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly(libs.junit.platform.launcher)
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 24
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.test {
    useJUnitPlatform()
    systemProperty("sfi.vectors", layout.projectDirectory.file("../../../docs/sfi/vectors.json").asFile.path)
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
