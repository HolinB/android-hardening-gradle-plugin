package com.holin.android.hardening.tasks

import com.holin.android.hardening.artifact.ArtifactPathBoundary
import com.holin.android.hardening.audit.LegacyPluginBaselineVerifier
import com.holin.android.hardening.audit.LegacyPluginDeclarationCodec
import com.holin.android.hardening.audit.LegacyPluginObservationCodec
import com.holin.android.hardening.state.AtomicFiles
import java.nio.file.Files
import org.gradle.api.DefaultTask
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.TaskAction

abstract class GenerateLegacyBaselineCandidateTask : DefaultTask() {
    init {
        doNotTrackState("Capture current sources and live legacy task identities on every request")
    }

    @get:Internal abstract val repositoryRoot: DirectoryProperty
    @get:Internal abstract val buildDirectory: DirectoryProperty
    @get:InputFile abstract val baselineFile: RegularFileProperty
    @get:Input abstract val declarations: ListProperty<String>
    @get:Input abstract val observations: ListProperty<String>
    @get:OutputFile abstract val candidateFile: RegularFileProperty
    @get:OutputFile abstract val changeReport: RegularFileProperty

    @TaskAction
    fun generate() {
        val root = repositoryRoot.get().asFile.toPath()
        val pinned = baselineFile.get().asFile.toPath().toAbsolutePath().normalize()
        val boundary = ArtifactPathBoundary(buildDirectory.get().asFile.toPath())
        val candidate = boundary.prepareOutput(candidateFile.get().asFile.toPath())
        val report = boundary.prepareOutput(changeReport.get().asFile.toPath())
        require(candidate != report && listOf(candidate, report).none {
            it == pinned || (Files.exists(it) && Files.isSameFile(it, pinned))
        }) { "legacy candidate outputs must be separate from the pinned baseline and each other" }
        Files.deleteIfExists(candidate)
        Files.deleteIfExists(report)
        val result = LegacyPluginBaselineVerifier.candidate(
            pinned,
            root,
            observations.get().map(LegacyPluginObservationCodec::decode),
            declarations.get().map(LegacyPluginDeclarationCodec::decode),
        )
        val changes = buildString {
            appendLine("Pinned baseline: ${root.relativize(pinned)}")
            appendLine("Changed fields: ${result.changes.size}")
            result.changes.forEach { appendLine(it) }
        }
        val files = AtomicFiles()
        files.replace(report, changes.toByteArray(Charsets.UTF_8))
        files.replace(candidate, result.json.toByteArray(Charsets.UTF_8))
        logger.lifecycle("Legacy baseline candidate: $candidate\nReview ${result.changes.size} changed fields in $report")
    }
}
