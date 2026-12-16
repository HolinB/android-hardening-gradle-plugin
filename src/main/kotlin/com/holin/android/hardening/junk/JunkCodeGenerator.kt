package com.holin.android.hardening.junk

import com.holin.android.hardening.state.Sha256
import com.holin.android.hardening.state.StrictJson
import groovy.json.JsonOutput
import groovy.json.JsonSlurper
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.Path
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.random.Random
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes.*

internal data class JunkClass(val name: String, val methods: List<JunkMethod>, val layout: String?)
internal data class JunkResource(val type: String, val name: String, val value: String = "")

internal data class JunkCodeInventory(
    val variant: String,
    val namespace: String,
    val policy: JunkCodePolicy,
    val lineageSeedSha256: String,
    val contentSaltSha256: String,
    val classes: List<JunkClass>,
    val resources: List<JunkResource>,
    val files: Map<String, String>,
    val generatedBytes: Long,
    val runtime: JunkRuntime?,
    val generatorVersion: Int = JunkCodePolicy.GENERATOR_VERSION,
) {
    fun encode(): String = JsonOutput.toJson(linkedMapOf(
        "schemaVersion" to generatorVersion, "generatorVersion" to generatorVersion,
        "variant" to variant, "namespace" to namespace, "policy" to policy.toMap(),
        "lineageSeedSha256" to lineageSeedSha256, "contentSaltSha256" to contentSaltSha256,
        "classes" to classes.map { item ->
            linkedMapOf<String, Any?>("name" to item.name, "methods" to item.methods.map { it.name }, "layout" to item.layout).apply {
                if (generatorVersion >= 3) put("descriptors", item.methods.map { it.descriptor })
            }
        },
        "resources" to resources.map { linkedMapOf("type" to it.type, "name" to it.name, "value" to it.value) },
        "files" to files, "generatedBytes" to generatedBytes,
        "runtime" to runtime?.toMap(),
    )) + "\n"

    companion object {
        fun read(path: Path): JunkCodeInventory {
            val text = Files.readString(path)
            StrictJson.validateDocument(text)
            val data = JsonSlurper().parseText(text) as Map<*, *>
            val version = data["generatorVersion"] as Int
            require(data["schemaVersion"] == version && version in 2..JunkCodePolicy.GENERATOR_VERSION) {
                "unsupported junkCode inventory version"
            }
            val policy = JunkCodePolicy.decode(JsonOutput.toJson(data["policy"]))
            val classes = (data["classes"] as List<*>).map { value ->
                val row = value as Map<*, *>
                val owner = row["name"] as String
                val names = row["methods"] as List<*>
                val descriptors = if (version == 2) List(names.size) { "(I)I" } else row["descriptors"] as List<*>
                require(names.size == descriptors.size && names.toSet().size == names.size) { "invalid junkCode signatures" }
                JunkClass(owner, names.indices.map { JunkMethod(owner, names[it] as String, descriptors[it] as String) }, row["layout"] as String?)
            }
            val resources = (data["resources"] as List<*>).map { value ->
                val row = value as Map<*, *>
                JunkResource(row["type"] as String, row["name"] as String, row["value"] as String)
            }
            require(classes.size.toLong() == policy.classCount.toLong() + policy.activityCount &&
                classes.count { it.layout != null } == policy.activityCount &&
                classes.all { it.methods.size == policy.methodCountPerClass && it.methods.distinct().size == it.methods.size } &&
                classes.map { it.name }.distinct().size == classes.size) { "junkCode class inventory does not match its policy" }
            require(resources.groupingBy { it.type }.eachCount() == mapOf(
                "layout" to policy.activityCount, "drawable" to policy.drawableCount, "string" to policy.stringCount,
            ).filterValues { it > 0 } && resources.map { it.type to it.name }.distinct().size == resources.size) {
                "junkCode resource inventory does not match its policy"
            }
            val runtime = (data["runtime"] as? Map<*, *>)?.let { JunkRuntime.decode(it, version) }
            require((runtime != null) == classes.any { it.methods.isNotEmpty() }) { "junkCode runtime entry missing or unexpected" }
            runtime?.validate(classes)
            return JunkCodeInventory(
                data["variant"] as String, data["namespace"] as String, policy,
                data["lineageSeedSha256"] as String, data["contentSaltSha256"] as String,
                classes, resources, (data["files"] as Map<*, *>).entries.associate { it.key as String to it.value as String },
                (data["generatedBytes"] as Number).toLong(), runtime, version,
            )
        }
    }
}

/** Generates only plugin-owned payload. Names use lineage entropy; bodies use invocation entropy. */
internal object JunkCodeGenerator {
    fun generate(
        policy: JunkCodePolicy,
        namespace: String,
        variant: String,
        seed: ByteArray,
        salt: ByteArray,
        output: Path,
    ): JunkCodeInventory {
        require(policy.enabled) { "junkCode generation is disabled" }
        require(namespace.matches(Regex("[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)*"))) { "invalid junkCode namespace" }
        require(seed.size == 32 && salt.size == 32) { "junkCode requires 32-byte seeds" }
        require(!Files.exists(output)) { "junkCode staging directory must be new" }
        Files.createDirectories(output)
        fun bytes(key: ByteArray, purpose: String): ByteArray = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal("hardening-junk-v1\u0000$namespace\u0000$variant\u0000$purpose".toByteArray(Charsets.UTF_8))
        }
        fun token(purpose: String): String = Sha256.hex(bytes(seed, purpose)).take(24)
        val root = "$namespace.hjn${token("package")}"
        val prefix = "hjn_${token("resource")}_"
        fun random(purpose: String) = Random(ByteBuffer.wrap(bytes(salt, purpose)).long)
        val classes = (0 until (policy.classCount + policy.activityCount)).map { index ->
            val activity = index >= policy.classCount
            val owner = "$root.p${index % policy.packageCount}.C${token("class/$index")}"
            val methods = List(policy.methodCountPerClass) { ordinal ->
                val identity = bytes(seed, "method/$index/$ordinal")
                val signature = JunkMethod.SIGNATURES[(identity.last().toInt() and 255) % JunkMethod.SIGNATURES.size]
                JunkMethod(owner, "m${Sha256.hex(identity).take(24)}", signature)
            }
            JunkClass(owner, methods,
                if (activity) "${prefix}layout_${index - policy.classCount}" else null)
        }
        val resources = buildList {
            classes.mapNotNull { it.layout }.forEach { add(JunkResource("layout", it)) }
            repeat(policy.drawableCount) { add(JunkResource("drawable", "${prefix}drawable_$it")) }
            repeat(policy.stringCount) { add(JunkResource("string", "${prefix}string_$it", Sha256.hex(bytes(salt, "string/$it")))) }
        }
        val runtime = JunkRuntime.create(classes, random("call-graph/$root")) { "$root.C${token("runtime/$it")}" }
        ZipOutputStream(Files.newOutputStream(output.resolve("classes.jar"))).use { zip ->
            classes.sortedBy { it.name }.forEach { item ->
                val owner = item.name.replace('.', '/')
                val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
                val parent = if (item.layout == null) "java/lang/Object" else "android/app/Activity"
                writer.visit(V1_8, ACC_PUBLIC or ACC_FINAL or ACC_SUPER, owner, null, parent, null)
                writer.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null).apply {
                    visitCode(); visitVarInsn(ALOAD, 0); visitMethodInsn(INVOKESPECIAL, parent, "<init>", "()V", false)
                    visitInsn(RETURN); visitMaxs(0, 0); visitEnd()
                }
                item.methods.forEach { method ->
                    JunkMethodTemplates.write(writer, method, random("${item.name}/${method.name}"), runtime?.links?.get(method))
                }
                if (item.layout != null) writer.visitMethod(ACC_PROTECTED, "onCreate", "(Landroid/os/Bundle;)V", null, null).apply {
                    visitCode(); visitVarInsn(ALOAD, 0); visitVarInsn(ALOAD, 1)
                    visitMethodInsn(INVOKESPECIAL, parent, "onCreate", "(Landroid/os/Bundle;)V", false)
                    visitVarInsn(ALOAD, 0)
                    visitFieldInsn(GETSTATIC, namespace.replace('.', '/') + "/R\$layout", item.layout, "I")
                    visitMethodInsn(INVOKEVIRTUAL, "android/app/Activity", "setContentView", "(I)V", false)
                    visitInsn(RETURN); visitMaxs(0, 0); visitEnd()
                }
                writer.visitEnd()
                zip.putNextEntry(ZipEntry("$owner.class").apply { time = 0L })
                zip.write(writer.toByteArray()); zip.closeEntry()
            }
            runtime?.groups?.sortedBy { it.name }?.forEach { group ->
                zip.putNextEntry(ZipEntry(group.name.replace('.', '/') + ".class").apply { time = 0L })
                zip.write(JunkRuntimeBytecode.generate(runtime, group, ByteBuffer.wrap(bytes(salt, "runtime/initial-value")).int))
                zip.closeEntry()
            }
        }
        fun write(relative: String, text: String) {
            val file = output.resolve(relative)
            Files.createDirectories(file.parent); Files.writeString(file, text)
        }
        val strings = resources.filter { it.type == "string" }
        val drawables = resources.filter { it.type == "drawable" }
        resources.filter { it.type == "layout" }.forEachIndexed { index, resource ->
            val text = strings.getOrNull(index % strings.size.coerceAtLeast(1))?.let { "@string/${it.name}" } ?: ""
            val background = drawables.getOrNull(index % drawables.size.coerceAtLeast(1))?.let { " android:background=\"@drawable/${it.name}\"" } ?: ""
            write("res/layout/${resource.name}.xml", "<TextView xmlns:android=\"http://schemas.android.com/apk/res/android\" android:layout_width=\"match_parent\" android:layout_height=\"match_parent\" android:text=\"$text\"$background/>\n")
        }
        drawables.forEach { resource ->
            val color = Sha256.hex(bytes(salt, resource.name)).take(6)
            write("res/drawable/${resource.name}.xml", "<shape xmlns:android=\"http://schemas.android.com/apk/res/android\" android:shape=\"rectangle\"><solid android:color=\"#$color\"/></shape>\n")
        }
        if (strings.isNotEmpty()) write("res/values/${prefix}strings.xml", "<resources>\n" + strings.joinToString("\n") {
            "<string name=\"${it.name}\" translatable=\"false\">${it.value}</string>"
        } + "\n</resources>\n")
        Files.createDirectories(output.resolve("res"))
        if (resources.isNotEmpty()) write("res/raw/${prefix}keep.xml",
            "<resources xmlns:tools=\"http://schemas.android.com/tools\" tools:keep=\"${resources.joinToString(",") { "@${it.type}/${it.name}" }}\"/>\n")
        write("keep.pro", (classes.map { it.name } + runtime?.groups.orEmpty().map { it.name }).joinToString(
            "\n", "# Exact plugin-generated classes only; preserve runtime calls and their bodies.\n", "\n") { "-keep class $it { *; }" })
        write("AndroidManifest.xml", JunkManifest.fragment(classes))
        val files = Files.walk(output).use { paths -> paths.filter(Files::isRegularFile).sorted().toList() }
        val inventory = JunkCodeInventory(variant, namespace, policy, Sha256.hex(seed), Sha256.hex(salt), classes, resources,
            files.associate { output.relativize(it).toString().replace('\\', '/') to Sha256.file(it) }, files.sumOf(Files::size), runtime)
        write("inventory.json", inventory.encode())
        return inventory
    }
}
