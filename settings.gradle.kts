import org.gradle.api.initialization.resolve.RepositoriesMode

pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

plugins {
    id("org.gradle.toolchains.foojay-resolver-convention") version "1.0.0"
    id("com.gradleup.nmcp.settings") version "1.6.2"
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        mavenCentral()
    }
}

rootProject.name = "kobol-crypto"

include(
    "kobol-crypto-core",
    "kobol-crypto-pqc-bc",
)

nmcpSettings {
    centralPortal {
        username = System.getenv("CENTRAL_USERNAME").orEmpty()
        password = System.getenv("CENTRAL_PASSWORD").orEmpty()
        publicationName = "kobol-crypto"
    }
}
