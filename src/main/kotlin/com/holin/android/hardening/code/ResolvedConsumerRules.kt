package com.holin.android.hardening.code

import java.io.File
import java.util.zip.ZipFile

/** Reads the resolved AGP consumer-rule transform and embedded JAR rules without reading class files. */
internal object ResolvedConsumerRules {
    fun read(consumerArtifacts: Collection<File>, runtimeArtifacts: Collection<File>): String = buildString {
        fun appendRule(file: File) {
            require(!java.nio.file.Files.isSymbolicLink(file.toPath())) { "symbolic consumer R8 rule: $file" }
            append(file.readText()).append('\n')
        }
        consumerArtifacts.sortedBy(File::getAbsolutePath).forEach { file ->
            if (file.isDirectory) file.walkTopDown().filter { it.isFile && it.extension in setOf("pro", "txt") }
                .sortedBy(File::getPath).forEach(::appendRule)
            else if (file.isFile && file.extension !in setOf("jar", "aar", "class")) appendRule(file)
        }
        runtimeArtifacts.sortedBy(File::getAbsolutePath).forEach { file ->
            if (file.isDirectory) {
                val embedded = file.resolve("META-INF/proguard")
                if (embedded.isDirectory) embedded.walkTopDown().filter { it.isFile && it.extension in setOf("pro", "txt") }
                    .sortedBy(File::getPath).forEach(::appendRule)
            } else if (file.isFile && file.extension in setOf("jar", "aar")) {
                ZipFile(file).use { zip ->
                    zip.entries().asSequence().filter { !it.isDirectory &&
                        (it.name == "proguard.txt" || it.name == "consumer-rules.pro" || it.name.startsWith("META-INF/proguard/")) }
                        .sortedBy { it.name }.forEach { entry ->
                            append(zip.getInputStream(entry).use { it.reader().readText() }).append('\n')
                        }
                }
            }
        }
    }
}
