package com.holin.android.hardening.junk

import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Label
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes.*
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.MethodInsnNode
import kotlin.random.Random

internal data class JunkMethod(val owner: String, val name: String, val descriptor: String = "(I)I") {
    init {
        require(descriptor in SIGNATURES) { "unsupported junkCode signature: $descriptor" }
    }

    fun toMap(): Map<String, String> = linkedMapOf("owner" to owner, "name" to name).apply {
        if (descriptor != "(I)I") put("descriptor", descriptor)
    }

    /** Each call consumes and produces one integer, including at a chain boundary. */
    fun emitCall(visitor: MethodVisitor) {
        when (descriptor.substringBefore(')')) {
            "(II" -> visitor.visitInsn(DUP)
            "(III" -> {
                visitor.visitInsn(DUP)
                visitor.visitInsn(DUP)
            }
            "(J" -> visitor.visitInsn(I2L)
            "(JI" -> {
                visitor.visitInsn(DUP)
                visitor.visitInsn(I2L)
                visitor.visitInsn(DUP2_X1)
                visitor.visitInsn(POP2)
            }
        }
        visitor.visitMethodInsn(INVOKESTATIC, owner.replace('.', '/'), name, descriptor, false)
        if (descriptor.endsWith('J')) visitor.visitInsn(L2I)
    }

    companion object {
        val SIGNATURES = listOf("(I)I", "(II)I", "(III)I", "(J)I", "(JI)I", "(I)J", "(II)J", "(J)J")

        fun decode(data: Map<*, *>) = JunkMethod(
            data["owner"] as String, data["name"] as String, if (data.containsKey("descriptor")) data["descriptor"] as String else "(I)I",
        )
    }
}

internal data class JunkCallGroup(val name: String, val targets: List<JunkMethod>)

/** Class references may be reciprocal. Each method belongs to exactly one bounded chain. */
internal data class JunkRuntime(
    val entryClass: String,
    val groups: List<JunkCallGroup>,
    val links: Map<JunkMethod, JunkMethod>,
) {
    fun toMap(): Map<String, Any> = linkedMapOf<String, Any>(
        "entryClass" to entryClass,
        "entryMethod" to "run",
        "groups" to groups.map { linkedMapOf("name" to it.name, "targets" to it.targets.map(JunkMethod::toMap)) },
    ).apply {
        if (links.isNotEmpty()) put("links", links.map { listOf(it.key.toMap(), it.value.toMap()) })
    }

    fun validate(classes: List<JunkClass>) {
        val payload = classes.flatMap { it.methods }.toSet()
        val support = groups.map { it.name }.toSet()
        require(groups.isNotEmpty() && support.size == groups.size && groups.last().name == entryClass &&
            support.intersect(classes.map { it.name }.toSet()).isEmpty()) { "invalid junkCode runtime classes" }
        require(links.all { (from, to) -> from in payload && to in payload && from.owner != to.owner }) {
            "invalid junkCode cross-class call"
        }
        val available = payload.toMutableSet()
        groups.forEach { group ->
            require(group.targets.isNotEmpty() && group.targets.size <= MAX_TARGETS) { "invalid junkCode call group size" }
            group.targets.forEach { root ->
                var method: JunkMethod? = root
                var depth = 0
                while (method != null) {
                    require(++depth <= MAX_DEPTH && available.remove(method)) {
                        "invalid, repeated or cyclic junkCode call target"
                    }
                    method = links[method]
                }
            }
            available.add(JunkMethod(group.name, "compute"))
        }
        require(available == setOf(JunkMethod(entryClass, "compute"))) { "junkCode runtime does not cover every generated method" }
    }

    companion object {
        const val MAX_TARGETS = 2048
        const val MAX_DEPTH = 5

        fun create(classes: List<JunkClass>, random: Random, name: (String) -> String): JunkRuntime? {
            val count = classes.firstOrNull()?.methods?.size ?: return null
            if (count == 0) return null
            val rows = classes.map { it.methods.shuffled(random) }
            val roots = mutableListOf<JunkMethod>()
            val links = linkedMapOf<JunkMethod, JunkMethod>()
            fun chain(methods: List<JunkMethod>) {
                roots.add(methods.first())
                methods.zipWithNext { caller, callee -> links[caller] = callee }
            }

            // Pair fresh classes in each round. A.f -> B.g and B.h -> A.i never revisit a method.
            var offset = 0
            while (offset < count) {
                val width = minOf(count - offset, 2 + random.nextInt(MAX_DEPTH - 1))
                val shuffled = rows.shuffled(random)
                if (width == 1) {
                    shuffled.map { it[offset] }.chunked(MAX_DEPTH).forEach(::chain)
                } else {
                    shuffled.chunked(2).forEach { pair ->
                        if (pair.size == 1) {
                            roots.addAll(pair.single().subList(offset, offset + width))
                        } else {
                            for (start in pair.indices) {
                                chain(List(width) { step -> pair[(start + step) % 2][offset + step] })
                            }
                        }
                    }
                }
                offset += width
            }
            var targets: List<JunkMethod> = roots.shuffled(random)
            val groups = mutableListOf<JunkCallGroup>()
            var level = 0
            while (targets.size > MAX_TARGETS) {
                targets = targets.chunked(MAX_TARGETS).mapIndexed { index, batch ->
                    val group = JunkCallGroup(name("batch/$level/$index"), batch)
                    groups.add(group)
                    JunkMethod(group.name, "compute")
                }
                level++
            }
            val entry = name("entry")
            groups.add(JunkCallGroup(entry, targets))
            return JunkRuntime(entry, groups, links).also { it.validate(classes) }
        }

        fun decode(data: Map<*, *>, version: Int): JunkRuntime {
            require(data["entryMethod"] == "run") { "unsupported junkCode runtime entry" }
            val groups = (data["groups"] as List<*>).map { value ->
                val group = value as Map<*, *>
                JunkCallGroup(group["name"] as String, (group["targets"] as List<*>).map { JunkMethod.decode(it as Map<*, *>) })
            }
            val links = linkedMapOf<JunkMethod, JunkMethod>()
            if (data.containsKey("links")) {
                require(version >= 3) { "unexpected legacy junkCode links" }
                (data["links"] as List<*>).forEach { value ->
                    val edge = value as List<*>
                    require(edge.size == 2)
                    val caller = JunkMethod.decode(edge.first() as Map<*, *>)
                    require(links.put(caller, JunkMethod.decode(edge.last() as Map<*, *>)) == null) {
                        "duplicate junkCode caller"
                    }
                }
            }
            return JunkRuntime(data["entryClass"] as String, groups, links)
        }
    }
}

internal object JunkRuntimeBytecode {
    fun generate(runtime: JunkRuntime, group: JunkCallGroup, initialValue: Int): ByteArray {
        val owner = group.name.replace('.', '/')
        val entry = group.name == runtime.entryClass
        val parent = if (entry) "android/app/Application" else "java/lang/Object"
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        writer.visit(V1_8, ACC_PUBLIC or ACC_FINAL or ACC_SUPER, owner, null, parent, null)
        writer.visitMethod(ACC_PUBLIC, "<init>", "()V", null, null).apply {
            visitCode(); visitVarInsn(ALOAD, 0); visitMethodInsn(INVOKESPECIAL, parent, "<init>", "()V", false)
            if (entry) visitMethodInsn(INVOKESTATIC, owner, "run", "()V", false)
            visitInsn(RETURN); visitMaxs(0, 0); visitEnd()
        }
        writer.visitMethod(ACC_PUBLIC or ACC_STATIC, "compute", "(I)I", null, null).apply {
            visitCode(); visitVarInsn(ILOAD, 0)
            group.targets.forEach { it.emitCall(this) }
            visitInsn(IRETURN); visitMaxs(0, 0); visitEnd()
        }
        if (entry) {
            writer.visitField(ACC_PRIVATE or ACC_STATIC or ACC_VOLATILE, "executed", "Z", null, null).visitEnd()
            writer.visitField(ACC_PRIVATE or ACC_STATIC or ACC_VOLATILE, "result", "I", null, null).visitEnd()
            writer.visitMethod(ACC_PUBLIC or ACC_STATIC or ACC_SYNCHRONIZED, "run", "()V", null, null).apply {
                visitCode()
                val done = Label()
                visitFieldInsn(GETSTATIC, owner, "executed", "Z"); visitJumpInsn(IFNE, done)
                visitLdcInsn(initialValue); visitMethodInsn(INVOKESTATIC, owner, "compute", "(I)I", false)
                visitFieldInsn(PUTSTATIC, owner, "result", "I")
                visitInsn(ICONST_1); visitFieldInsn(PUTSTATIC, owner, "executed", "Z")
                visitLabel(done); visitInsn(RETURN); visitMaxs(0, 0); visitEnd()
            }
        }
        writer.visitEnd()
        return writer.toByteArray()
    }
}

internal data class JunkApplicationInjection(val bytes: ByteArray, val calls: Int)

/** Insert a stack-neutral call only after a constructor completes successfully. */
internal object JunkApplicationBootstrap {
    fun install(bytes: ByteArray, entryClass: String): JunkApplicationInjection {
        val node = ClassNode().also { ClassReader(bytes).accept(it, 0) }
        require(node.access and (ACC_INTERFACE or ACC_ABSTRACT) == 0) { "junkCode requires a concrete Application class" }
        val owner = entryClass.replace('.', '/')
        val inserted = node.methods.filter { it.name == "<init>" }.flatMap { method ->
            require(method.instructions.toArray().none { it is MethodInsnNode && it.owner == owner && it.name == "run" }) {
                "junkCode Application call is already present"
            }
            method.instructions.toArray().filter { it.opcode == RETURN }.map { instruction ->
                val call = MethodInsnNode(INVOKESTATIC, owner, "run", "()V", false)
                method.instructions.insertBefore(instruction, call)
                method to call
            }
        }
        require(inserted.isNotEmpty()) { "junkCode Application has no successful constructor return" }
        val result = ClassWriter(0).also(node::accept).toByteArray()
        inserted.forEach { (method, call) -> method.instructions.remove(call) }
        val restored = ClassWriter(0).also(node::accept).toByteArray()
        val normalized = ClassWriter(0).also { ClassReader(bytes).accept(it, 0) }.toByteArray()
        require(restored.contentEquals(normalized)) { "junkCode Application constructor inverse proof failed" }
        return JunkApplicationInjection(result, inserted.size)
    }
}
