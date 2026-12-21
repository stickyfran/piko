plugins {
    id("ru.vyarus.animalsniffer")
}

group = "stickyfran"

// Gradle orders smali's commit hashes as versions, so older transitive revisions can win.
val smaliRevision = libs.versions.smali.get()
configurations.configureEach {
    resolutionStrategy.eachDependency {
        if (requested.group == "com.github.MorpheApp.smali") useVersion(smaliRevision)
    }
}

patches {
    about {
        name = "stickyfran Piko patches"
        description = "Personal Morphe patches for Instagram"
        source = "https://github.com/stickyfran/piko"
        author = "stickyfran"
        contact = "https://github.com/stickyfran"
        website = "https://github.com/stickyfran/piko"
        license = "GNU General Public License v3.0"
    }
}

dependencies {
    // Runtime signature for patch code running inside Morphe Manager on Android 29+.
    add("signature", "com.toasttab.android:gummy-bears-api-29:0.15.0@signature")

    implementation(libs.morphe.patches.library)
}

tasks {
    processResources {
        from(rootProject.file("NOTICE"))
    }

    matching { it.name == "check" || it.name == "buildAndroid" || it.name == "jar" }.configureEach {
        dependsOn("animalsnifferMain")
    }

    register<JavaExec>("generatePatchesList") {
        description = "Build patch with patch list"

        dependsOn(build)

        classpath = sourceSets["main"].runtimeClasspath
        mainClass.set("app.morphe.util.PatchListGeneratorKt")
    }
}
