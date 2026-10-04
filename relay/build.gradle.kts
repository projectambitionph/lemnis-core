plugins {
    id("org.jetbrains.kotlin.jvm")
    application
}

kotlin {
    jvmToolchain(17)
}

// The relay: one small program anyone can run on a VPS.
// `./gradlew :relay:installDist` builds relay/build/install/relay/bin/relay.
application {
    mainClass.set("com.projectambitionph.lemnis.relay.MainKt")
    applicationName = "relay"
}

dependencies {
    implementation(project(":core"))
}
