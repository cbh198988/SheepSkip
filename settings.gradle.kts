pluginManagement {
    repositories {
        maven { url = uri("https://maven.aliyun.com/repository/gradle-plugin") }
        maven { url = uri("https://maven.aliyun.com/repository/google") }
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        google()
        gradlePluginPortal()
        mavenCentral()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven { url = uri("https://maven.aliyun.com/repository/google") }
        maven { url = uri("https://maven.aliyun.com/repository/public") }
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
    }
}
rootProject.name = "SheepSkip"
include(":app")
// 羊跳跳 DNS 过滤：ShieldDNS 的本地 DNS 过滤核心
include(":shielddns")
// Explicit opt-in: isolated real-device host/Binder verification, never part of release assembly.
if (providers.gradleProperty("platformProbe").orNull == "true") include(":platformProbe", ":automationFixture")
