package com.holin.android.hardening

import com.holin.android.hardening.state.Sha256
import java.nio.file.Files
import java.nio.file.Path
import java.util.Properties
import java.util.zip.ZipFile
import org.gradle.api.Project

/** Distinguishes Gradle's resolved original plugin from its instrumented class loader copy. */
internal object HardeningPluginArtifactIdentity {
    data class Identity(val sha256: String, val kind: String, val resolvedPath: Path, val loadedPath: Path,
        val loadedSha256: String, val loadedKind: String) {
        fun values(): Map<String, String> = mapOf("sha256" to sha256, "hashKind" to kind,
            "resolvedArtifact" to resolvedPath.toString(), "loadedCodeSource" to loadedPath.toString(),
            "loadedCodeSourceSha256" to loadedSha256, "loadedCodeSourceHashKind" to loadedKind)
    }

    fun inspect(project: Project): Identity {
        val loaded = Path.of(AndroidHardeningPlugin::class.java.protectionDomain.codeSource.location.toURI()).toAbsolutePath().normalize()
        if (Files.isDirectory(loaded)) {
            val hash = Sha256.canonicalPayload(loaded)
            return Identity(hash, "CANONICAL_CLASSES_DIRECTORY_HOLIN_1_3", loaded, loaded, hash, "CANONICAL_CLASSES_DIRECTORY_HOLIN_1_3")
        }
        require(pluginJar(loaded)) { "loaded hardening plugin has no valid plugin descriptor: $loaded" }
        val resolved = generateSequence(project) { it.parent }.flatMap { owner ->
            owner.buildscript.configurations.findByName("classpath")?.incoming?.artifacts?.artifacts.orEmpty().asSequence().map { it.file.toPath().toAbsolutePath().normalize() }
        }.distinct().filter(::pluginJar).toList()
        val instrumented = loaded.fileName.toString().startsWith("instrumented-") || loaded.any { it.toString() == "instrumented" }
        val originals = if (resolved.isEmpty()) {
            require(!instrumented) {
                "cannot establish the original resolved hardening plugin artifact from an instrumented code source: $loaded"
            }
            listOf(loaded)
        } else resolved
        val hashes = originals.associateWith(Sha256::file)
        require(hashes.values.distinct().size == 1) { "resolved hardening plugin artifacts have conflicting identities: ${hashes.keys}" }
        val original = originals.sortedBy(Path::toString).first()
        val loadedHash = Sha256.file(loaded)
        require(instrumented || loadedHash == hashes.getValue(original)) { "loaded hardening plugin differs from the resolved original artifact" }
        return Identity(hashes.getValue(original), "RAW_JAR_SHA256", original, loaded, loadedHash, "RAW_JAR_SHA256")
    }

    private fun pluginJar(path: Path): Boolean = Files.isRegularFile(path) && path.fileName.toString().endsWith(".jar") &&
        runCatching { ZipFile(path.toFile()).use { zip ->
            val descriptor = zip.getEntry("META-INF/gradle-plugins/com.holin.android.hardening.properties") ?: return@use false
            val properties = Properties().also { values -> zip.getInputStream(descriptor).use(values::load) }
            properties.getProperty("implementation-class") == AndroidHardeningPlugin::class.java.name &&
                zip.getEntry(AndroidHardeningPlugin::class.java.name.replace('.', '/') + ".class") != null
        } }.getOrDefault(false)
}
