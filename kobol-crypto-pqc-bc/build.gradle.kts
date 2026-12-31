import org.gradle.api.publish.PublishingExtension
import org.gradle.api.publish.maven.MavenPublication
import org.gradle.api.tasks.SourceSetContainer
import org.gradle.api.tasks.javadoc.Javadoc
import org.gradle.api.tasks.testing.Test
import org.gradle.external.javadoc.StandardJavadocDocletOptions
import org.gradle.jvm.toolchain.JavaLanguageVersion
import org.gradle.jvm.toolchain.JavaToolchainService

plugins {
    `java-library`
    `maven-publish`
}

group = "org.kobol-lang.crypto"
description = "Java 8 Bouncy Castle hybrid ML-KEM-768 and X25519 adapter for Kobol."

val javaRelease = 8
val maxBytecodeMajor = 52
val expectedBouncyCastle = "1.87"

dependencies {
    api(project(":kobol-crypto-core"))
    implementation(libs.bcprov)

    testImplementation(platform(libs.junit5.bom))
    testImplementation(libs.junit5.jupiter)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
    withSourcesJar()
    withJavadocJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(javaRelease)
    options.encoding = "UTF-8"
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Xlint:-options", "-Werror"))
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}

tasks.withType<Javadoc>().configureEach {
    options.encoding = "UTF-8"
        if (JavaVersion.current().isJava9Compatible) {
            (options as StandardJavadocDocletOptions).addBooleanOption("Xdoclint:none", true)
        }
}

    val toolchains = extensions.getByType<JavaToolchainService>()

    fun launcher(version: Int) = toolchains.launcherFor {
        languageVersion.set(JavaLanguageVersion.of(version))
    }

    tasks.named<Test>("test") {
        javaLauncher.set(launcher(javaRelease))
    }

    val extraTestTasks = listOf(17, 21).map { jvm ->
        tasks.register<Test>("testJava$jvm") {
            group = "verification"
            description = "Run the Bouncy Castle adapter tests on Java $jvm."
            val sourceSets = project.extensions.getByType<SourceSetContainer>()
            testClassesDirs = sourceSets.getByName("test").output.classesDirs
            classpath = sourceSets.getByName("test").runtimeClasspath
            javaLauncher.set(launcher(jvm))
        }
    }

tasks.register("verifyBytecode") {
    group = "verification"
        description = "Fail if the provider adapter exceeds the Java 8 bytecode floor."
    dependsOn(tasks.named("classes"))
    doLast {
        val sourceSets = project.extensions.getByType<SourceSetContainer>()
        val classes = sourceSets.getByName("main").output.classesDirs.files.flatMap { dir ->
            if (dir.exists()) {
                dir.walkTopDown().filter { it.isFile && it.extension == "class" }.toList()
            } else {
                emptyList()
            }
        }
        check(classes.isNotEmpty()) { "No compiled classes found in ${project.name}." }
        classes.forEach { file ->
            check(file.name != "module-info.class") { "module-info.class is not allowed: $file" }
            val bytes = file.readBytes()
            val major = (bytes[6].toInt() and 0xff) * 256 + (bytes[7].toInt() and 0xff)
            check(major <= maxBytecodeMajor) {
                "$file has major $major; ${project.name} requires $maxBytecodeMajor or lower."
            }
        }
        println("${project.name}: bytecode gate passed (${classes.size} classes, major <= $maxBytecodeMajor).")
    }
}

tasks.register("verifyDependencies") {
    group = "verification"
    description = "Fail if the adapter resolves an unexpected provider graph."
    doLast {
        val artifacts = configurations.getByName("runtimeClasspath")
            .resolvedConfiguration
            .resolvedArtifacts
            .map { it.moduleVersion.id }
        val bouncyCastle = artifacts.filter { it.group == "org.bouncycastle" }
        check(bouncyCastle.isNotEmpty()) { "${project.name} must resolve Bouncy Castle." }
        check(bouncyCastle.all { it.version == expectedBouncyCastle }) {
            "Bouncy Castle must resolve $expectedBouncyCastle; found $bouncyCastle."
        }
        check(artifacts.count {
            it.group == "org.kobol-lang.crypto" && it.name == "kobol-crypto-core"
        } == 1) { "${project.name} must resolve exactly one kobol-crypto-core." }
        println("${project.name}: dependency gate passed (Bouncy Castle $expectedBouncyCastle).")
    }
}

tasks.named("check") {
    dependsOn(extraTestTasks, "verifyBytecode", "verifyDependencies")
}

tasks.named<Jar>("jar") {
    manifest {
        attributes("Automatic-Module-Name" to "org.kobol_lang.crypto.pqc.bc")
    }
}

extensions.configure<PublishingExtension> {
    publications {
        create<MavenPublication>("mavenJava") {
            from(components["java"])
        }
    }
}
