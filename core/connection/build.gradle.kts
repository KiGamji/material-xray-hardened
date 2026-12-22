plugins {
    id("materialxray.jvm.library")
}

dependencies {
    implementation(project(":core:model"))
    implementation(project(":core:common"))
    implementation(project(":core:xray"))
    implementation(project(":core:network"))
    implementation(project(":core:root"))
    implementation(project(":core:database"))
    implementation(project(":core:data"))
    implementation(project(":core:telemetry"))

    implementation(libs.coroutines.core)
    implementation(libs.serialization.json)
}

tasks.register<Test>("liveKernelTest") {
    group = "verification"
    description = "Runs live Linux network-namespace packet-leak tests via root or WSL2."
    val testSourceSet = sourceSets.named("test").get()
    testClassesDirs = testSourceSet.output.classesDirs
    classpath = testSourceSet.runtimeClasspath
    systemProperty("mxray.liveKernel", "true")
    filter {
        includeTestsMatching("com.material.xray.core.connection.live.*")
    }
    outputs.upToDateWhen { false }
}
