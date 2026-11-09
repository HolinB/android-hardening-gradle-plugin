package com.holin.android.hardening.tasks

import com.android.aapt.Resources
import com.holin.android.hardening.HardeningPluginArtifactIdentity
import com.holin.android.hardening.junk.JunkCodeInventory
import com.holin.android.hardening.artifact.BundleRewriteManifestCodec
import com.holin.android.hardening.artifact.BundleVerificationReportCodec
import com.holin.android.hardening.artifact.UniversalApkVerificationReportCodec
import com.holin.android.hardening.runtime.RuntimeClosure
import com.holin.android.hardening.runtime.RuntimeEnvelope
import com.holin.android.hardening.runtime.RuntimeImageRecord
import com.holin.android.hardening.runtime.RuntimeImageResources
import com.holin.android.hardening.state.AtomicFiles
import com.holin.android.hardening.state.PreparedStateCodec
import com.holin.android.hardening.state.Sha256
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipFile
import org.gradle.api.DefaultTask
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault

/** Publishes provenance only after reparsing and authenticating this invocation's final signed artifact. */
@DisableCachingByDefault
abstract class VerifyHardeningDeliveryTask : DefaultTask() {
    @get:Input abstract val variantName: Property<String>
    @get:Input abstract val pluginJarSha256: Property<String>
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val ordinaryBundle: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val signedBundle: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val preparedState: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val lineageSeed: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val mapping: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val mappingReport: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val transformationReport: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val bundleReport: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val rewriteManifest: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val controlledReport: RegularFileProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val runtimeStringReport: RegularFileProperty
    @get:Optional @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val runtimeClosure: RegularFileProperty
    @get:Optional @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val universalApk: RegularFileProperty
    @get:Optional @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val apkReport: RegularFileProperty
    @get:Input abstract val junkCodeEnabled: Property<Boolean>
    @get:Optional @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val junkCodeInventory: RegularFileProperty
    @get:Optional @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val junkCodeAabReport: RegularFileProperty
    @get:Optional @get:InputFile @get:PathSensitive(PathSensitivity.NONE) abstract val junkCodeApkReport: RegularFileProperty
    @get:OutputFile abstract val deliveryReport: RegularFileProperty
    @get:Internal abstract val publishedDeliveryReport: RegularFileProperty

    init { outputs.upToDateWhen { false }; junkCodeEnabled.convention(false) }

    @TaskAction fun verifyDelivery() {
        val plugin = HardeningPluginArtifactIdentity.inspect(project)
        require(pluginJarSha256.get() == plugin.sha256) { "delivery plugin SHA256 pin differs from the actual resolved plugin artifact" }
        fun path(property: RegularFileProperty): Path = property.get().asFile.toPath().toAbsolutePath().normalize().also {
            require(Files.isRegularFile(it) && !Files.isSymbolicLink(it)) { "delivery input is missing or unsafe: $it" }
        }
        fun json(property: RegularFileProperty): Map<*, *> = JsonSlurper().parse(path(property).toFile()) as Map<*, *>
        val state = PreparedStateCodec.read(path(preparedState))
        val bundle = BundleVerificationReportCodec.decode(Files.readString(path(bundleReport)))
        val aab = path(signedBundle)
        val ordinary = path(ordinaryBundle)
        val aabHash = Sha256.file(aab)
        val mappingEvidence = json(mappingReport)
        val transformation = json(transformationReport)
        require(pluginJarSha256.get().matches(Regex("[a-f0-9]{64}"))) { "delivery plugin JAR SHA256 is invalid" }
        require(bundle.variant == variantName.get() && state.coordinates.variant == variantName.get()) { "delivery variant identity mismatch" }
        require(bundle.hardenedAabSha256 == aabHash && bundle.ordinaryAabSha256 == Sha256.file(ordinary)) { "delivery AAB provenance mismatch" }
        require(bundle.contentSaltSha256 == state.contentSaltSha256 && transformation["contentSaltSha256"] == state.contentSaltSha256) { "delivery reports belong to another invocation" }
        require(transformation["sourceAabSha256"] == Sha256.file(ordinary)) { "delivery transformation source differs from the ordinary AAB" }
        require(mappingEvidence["status"] == "PASS" && mappingEvidence["retraceVerified"] == true &&
            mappingEvidence["variant"] == variantName.get() && mappingEvidence["contentSaltSha256"] == state.contentSaltSha256 &&
            mappingEvidence["hardenedAabSha256"] == aabHash && mappingEvidence["currentMappingSha256"] == Sha256.file(path(mapping)) &&
            mappingEvidence["transformationReportSha256"] == Sha256.file(path(transformationReport)) &&
            mappingEvidence["bundleVerificationReportSha256"] == Sha256.file(path(bundleReport))) { "delivery mapping evidence is missing, stale or bound to the wrong report" }
        val closure = runtimeClosure.orNull?.asFile?.readText()?.let(RuntimeClosure::read)
        val stringEvidence = json(runtimeStringReport)
        val controlled = json(controlledReport)
        val expectedRuntimeFingerprint = Sha256.hex((Sha256.file(ordinary) + ":" +
            (runtimeClosure.orNull?.asFile?.toPath()?.let(Sha256::file) ?: "disabled")).toByteArray(Charsets.UTF_8))
        require(stringEvidence["variant"] == variantName.get() && stringEvidence["inputFingerprint"] == expectedRuntimeFingerprint) {
            "delivery runtime string report is stale or belongs to another candidate"
        }
        require(controlled["variant"] == variantName.get() && controlled["sourceAabSha256"] == Sha256.file(ordinary) &&
            controlled["contentSaltSha256"] == state.contentSaltSha256 && controlled["inputFingerprint"] == expectedRuntimeFingerprint) {
            "delivery controlled transformation report is stale or belongs to another candidate"
        }
        val manifest = BundleRewriteManifestCodec.read(path(rewriteManifest))
        require(manifest.originalAabSha256 == Sha256.file(ordinary) && manifest.contentSaltSha256 == state.contentSaltSha256) {
            "delivery rewrite manifest belongs to another candidate"
        }
        val seed = Files.readAllBytes(path(lineageSeed))
        val key = RuntimeEnvelope.key(seed)
        seed.fill(0)
        val runtime = try { verifyRuntime(ordinary, aab, closure, stringEvidence, controlled, path(rewriteManifest), key) }
        finally { key.fill(0) }
        val apk = if (universalApk.isPresent) {
            require(apkReport.isPresent) { "delivery APK requires a verification report" }
            val evidence = UniversalApkVerificationReportCodec.decode(Files.readString(path(apkReport)))
            require(evidence.variant == variantName.get() && evidence.contentSaltSha256 == state.contentSaltSha256 &&
                evidence.hardenedAabSha256 == aabHash && evidence.universalApkSha256 == Sha256.file(path(universalApk))) {
                "delivery APK is stale or belongs to another AAB/invocation"
            }
            mapOf("status" to "GENERATED_AND_VERIFIED", "path" to path(universalApk).toString(),
                "sha256" to evidence.universalApkSha256, "reportSha256" to Sha256.file(path(apkReport)))
        } else mapOf("status" to "NOT_GENERATED_THIS_INVOCATION")
        val junk = verifyJunk(aabHash, if (universalApk.isPresent) Sha256.file(path(universalApk)) else null,
            state.contentSaltSha256, state.identity.seedHash, state.coordinates.namespace)
        fun artifact(property: RegularFileProperty): Map<String, String> = mapOf("path" to path(property).toString(), "sha256" to Sha256.file(path(property)))
        val report = mapOf("schemaVersion" to 1, "status" to "PASS", "variant" to variantName.get(),
            "buildIdentity" to state.contentSaltSha256, "lineageId" to state.identity.lineageId,
            "configurationSha256" to state.coordinates.configurationSha256, "pluginJarSha256" to plugin.sha256, "pluginArtifact" to plugin.values(),
            "inputFingerprint" to Sha256.hex((Sha256.file(ordinary) + ":" + state.coordinates.configurationSha256 + ":" +
                plugin.sha256 + ":" + (runtimeClosure.orNull?.asFile?.toPath()?.let(Sha256::file) ?: "disabled")).toByteArray()),
            "signedAab" to artifact(signedBundle), "ordinaryAab" to artifact(ordinaryBundle), "apk" to apk,
            "mapping" to (artifact(mapping) + mapOf("report" to artifact(mappingReport), "transformationReportSha256" to Sha256.file(path(transformationReport)))),
            "reports" to mapOf("transformation" to artifact(transformationReport), "bundle" to artifact(bundleReport),
                "controlled" to artifact(controlledReport), "runtimeStrings" to artifact(runtimeStringReport)),
            "runtimeFinalArtifactVerification" to runtime,
            "junkCode" to junk,
            "acceptance" to mapOf("api26Runtime" to "PENDING", "businessQa" to "PENDING"))
        val bytes = JsonOutput.prettyPrint(JsonOutput.toJson(report)).toByteArray(Charsets.UTF_8)
        listOf(deliveryReport, publishedDeliveryReport).forEach { output ->
            val destination = output.get().asFile.toPath(); Files.createDirectories(destination.parent); AtomicFiles().replace(destination, bytes)
        }
    }

    private fun verifyJunk(aabSha256: String, apkSha256: String?, contentSaltSha256: String,
        lineageSeedSha256: String, namespace: String): Map<String, Any> {
        if (!junkCodeEnabled.get()) return mapOf("enabled" to false)
        fun requiredFile(property: RegularFileProperty): Path {
            require(property.isPresent) { "enabled junkCode delivery is missing inventory or final-artifact verification evidence" }
            return property.get().asFile.toPath().toAbsolutePath().normalize().also {
                require(Files.isRegularFile(it) && !Files.isSymbolicLink(it)) { "junkCode delivery evidence is missing or unsafe: $it" }
            }
        }
        fun artifact(path: Path): Map<String, String> = mapOf("path" to path.toString(), "sha256" to Sha256.file(path))
        val inventoryPath = requiredFile(junkCodeInventory)
        val inventory = JunkCodeInventory.read(inventoryPath)
        require(inventory.policy.enabled && inventory.variant == variantName.get() && inventory.namespace == namespace &&
            inventory.contentSaltSha256 == contentSaltSha256 && inventory.lineageSeedSha256 == lineageSeedSha256) {
            "junkCode delivery inventory belongs to another variant, lineage or invocation"
        }
        val inventoryHash = Sha256.hex(inventory.encode().toByteArray(Charsets.UTF_8))
        val methodCount = inventory.classes.sumOf { it.methods.size }
        fun count(value: Any?, expected: Int): Boolean = value is Number && value.toDouble() == expected.toDouble()
        fun verified(property: RegularFileProperty, kind: String, hash: String): Map<String, Any> {
            val reportPath = requiredFile(property)
            val evidence = JsonSlurper().parse(reportPath.toFile()) as Map<*, *>
            require(evidence["schemaVersion"] == 2 && evidence["status"] == "PASS" && evidence["artifactKind"] == kind &&
                evidence["variant"] == variantName.get() && evidence["artifactSha256"] == hash &&
                evidence["contentSaltSha256"] == contentSaltSha256 && evidence["inventorySha256"] == inventoryHash &&
                count(evidence["classes"], inventory.classes.size) && count(evidence["generatedMethods"], methodCount) &&
                count(evidence["activities"], inventory.classes.count { it.layout != null }) && count(evidence["resources"], inventory.resources.size)) {
                "junkCode final $kind evidence is missing, stale or bound to another artifact/inventory"
            }
            val calls = evidence["runtimeCalls"] as? Map<*, *>
            val runtime = inventory.runtime
            require(if (runtime == null) calls == null else calls != null && calls["status"] == "PASS" &&
                calls["entryClass"] == runtime.entryClass &&
                count(calls["reachableGeneratedMethods"], methodCount) && count(calls["runtimeClasses"], runtime.groups.size)) {
                "junkCode final $kind call graph does not establish every generated method's reachability"
            }
            val result = linkedMapOf<String, Any>("status" to "GENERATED_AND_VERIFIED", "report" to artifact(reportPath),
                "artifactSha256" to hash, "generatedMethods" to methodCount,
                "runtimeCalls" to if (runtime == null) mapOf("status" to "NOT_APPLICABLE_NO_GENERATED_METHODS")
                    else mapOf("status" to "PASS", "entryClass" to runtime.entryClass, "runtimeClasses" to runtime.groups.size))
            if (runtime != null) result["reachableGeneratedMethods"] = methodCount
            return result
        }
        val aab = verified(junkCodeAabReport, "AAB", aabSha256)
        val apk = if (apkSha256 == null) mapOf("status" to "NOT_GENERATED_THIS_INVOCATION") else verified(junkCodeApkReport, "APK", apkSha256)
        return mapOf("enabled" to true, "inventory" to artifact(inventoryPath), "canonicalInventorySha256" to inventoryHash,
            "generatedMethods" to methodCount, "aab" to aab, "apk" to apk)
    }

    private fun verifyRuntime(ordinary: Path, signed: Path, closure: RuntimeClosure?, strings: Map<*, *>, controlled: Map<*, *>,
        manifestPath: Path, key: ByteArray): Map<String, Any> {
        if (closure == null) return mapOf("enabled" to false)
        return ZipFile(ordinary.toFile()).use { before ->
            ZipFile(signed.toFile()).use { after ->
                fun bytes(archive: ZipFile, name: String): ByteArray {
                    val entry = requireNotNull(archive.getEntry(name)) { "final runtime verification archive entry is missing: $name" }
                    require(!entry.isDirectory) { "final runtime verification requires a file entry: $name" }
                    return archive.getInputStream(entry).use { it.readBytes() }
                }
                val originalTable = Resources.ResourceTable.parseFrom(bytes(before, "base/resources.pb"))
                val finalTable = Resources.ResourceTable.parseFrom(bytes(after, "base/resources.pb"))
                fun stringEntries(table: Resources.ResourceTable): Map<Int, Resources.Entry> = table.packageList.flatMap { pkg ->
                    pkg.typeList.filter { it.name == "string" }.flatMap { type -> type.entryList.map { entry ->
                        ((pkg.packageId.id shl 24) or (type.typeId.id shl 16) or entry.entryId.id) to entry
                    } }
                }.toMap()
                val originals = stringEntries(originalTable)
                val finals = stringEntries(finalTable)
                val transformedNames = (strings["entries"] as? List<*>).orEmpty().filterIsInstance<Map<*, *>>()
                    .filter { it["transformed"] == true }.map { it["name"] as String }.toSet()
                val expectedIds = originals.filterValues { it.name in transformedNames }.keys
                val envelopeIds = finals.filterValues { entry -> entry.configValueList.any {
                    it.value.item.hasStr() && it.value.item.str.value.startsWith(RuntimeEnvelope.prefix(key))
                } }.keys
                require(envelopeIds == expectedIds) { "final runtime string envelope IDs differ from the report; missing or stale entries cannot establish final verification" }
                var configurations = 0
                originals.filterValues { it.name in transformedNames }.forEach { (id, entry) ->
                    val finalEntry = requireNotNull(finals[id]) { "final runtime string ID disappeared" }
                    val restored = finalEntry.configValueList.associate { config ->
                        Sha256.hex(config.config.toByteArray()) to RuntimeEnvelope.decodeString(config.value.item.str.value, key)
                    }
                    val expected = entry.configValueList.associate { Sha256.hex(it.config.toByteArray()) to it.value.item.str.value }
                    require(restored == expected && restored.size == finalEntry.configValueCount) { "final runtime string locale/configuration/value mismatch: ${entry.name}" }
                    configurations += restored.size
                }
                require(originals.values.count { it.name in transformedNames } == transformedNames.size) { "final runtime string evidence names are absent or ambiguous" }
                closure.assets.forEach { (name, sourceHash) ->
                    val original = bytes(before, "base/assets/$name")
                    require(Sha256.hex(original) == sourceHash && RuntimeEnvelope.decrypt(bytes(after, "base/assets/" + RuntimeEnvelope.assetPath(name, key)), key).contentEquals(original)) {
                        "final runtime asset authentication/value mismatch: $name"
                    }
                }
                val manifest = BundleRewriteManifestCodec.read(manifestPath)
                val imageRows = (controlled["runtimeImages"] as? Map<*, *>)?.get("entries") as? List<*> ?: emptyList<Any>()
                val protectedImagePaths = imageRows.filterIsInstance<Map<*, *>>().filter { it["transformed"] == true }.map { it["path"] as String }.toSet()
                require(protectedImagePaths == manifest.entries.filter { it.semanticVerifier == com.holin.android.hardening.artifact.BundleSemanticVerifier.IMAGE_RUNTIME_EQUIVALENCE }.mapTo(linkedSetOf()) { requireNotNull(it.oldPath) }) {
                    "final image report does not cover the invocation's protected image entries"
                }
                require(closure.assets.keys.mapTo(linkedSetOf()) { "base/assets/$it" } == manifest.entries.filter {
                    it.semanticVerifier == com.holin.android.hardening.artifact.BundleSemanticVerifier.ASSET_RUNTIME_EQUIVALENCE
                }.mapTo(linkedSetOf()) { requireNotNull(it.oldPath) }) { "final asset closure differs from the invocation's manifest" }
                var images = 0
                imageRows.filterIsInstance<Map<*, *>>().filter { it["transformed"] == true }.forEach { row ->
                    val old = row["path"] as String
                    val rewritten = manifest.entries.single { it.oldPath == old }
                    val config = originalTable.packageList.flatMap { it.typeList }.flatMap { it.entryList }.flatMap { it.configValueList }
                        .single { it.value.item.hasFile() && "base/" + it.value.item.file.path == old }
                    val record = RuntimeImageRecord(old, requireNotNull(rewritten.newPath), config.value.item.file.typeValue, config.config.density, closure.helper)
                    RuntimeImageResources.verify(bytes(before, old), bytes(after, record.newPath), record, key)
                    images++
                }
                mapOf("enabled" to true, "artifact" to "SIGNED_AAB", "finalArtifactVerified" to true,
                    "authenticatedStrings" to transformedNames.size, "localeConfigurations" to configurations,
                    "authenticatedAssets" to closure.assets.size, "authenticatedImages" to images,
                    "stringLocaleFormatAndOriginalValuesEqual" to true, "imageOriginalBytesEqual" to true,
                    "deviceDrawableStateAndBusinessAcceptance" to "SEPARATE_RUNTIME_EVIDENCE_REQUIRED")
            }
        }
    }
}
