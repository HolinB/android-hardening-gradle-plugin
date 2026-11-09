package com.holin.android.hardening.code

import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.IntInsnNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.JumpInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.LookupSwitchInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TableSwitchInsnNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode
import org.objectweb.asm.tree.analysis.Analyzer
import org.objectweb.asm.tree.analysis.Frame
import org.objectweb.asm.tree.analysis.SourceInterpreter
import org.objectweb.asm.tree.analysis.SourceValue

/** Proves the receiver and generic argument of reflective inflation in one candidate method. */
internal object ViewBindingReflectionFlow {
    data class Contract(val parameters: Set<Int>, val signatures: Set<String>)

    fun parameters(owner: String, method: MethodNode): Contract? = runCatching {
        if (method.access and Opcodes.ACC_STATIC != 0) return@runCatching null
        Proof(owner, method).parameters()
    }.getOrNull()

    private data class Origin(val kind: Kind, val index: Int = 0, val text: String = "")
    private enum class Kind { THIS, CLASS, SUPER, ARGUMENTS, PARAMETER, INTEGER, TEXT, CLASS_ARRAY, TYPE_LITERAL }

    private class Proof(owner: String, private val method: MethodNode) {
        private val instructions = method.instructions.toArray()
        private val indices = instructions.withIndex().associate { it.value to it.index }
        private val frames = Analyzer(object : SourceInterpreter(Opcodes.ASM9) {}).analyze(owner, method)
        private val origins = hashMapOf<AbstractInsnNode, Origin?>()

        fun parameters(): Contract? {
            val parameters = sortedSetOf<Int>()
            val signatures = sortedSetOf<String>()
            for (instruction in instructions) {
                val frame = frames[indices.getValue(instruction)] ?: continue
                when (instruction.opcode) {
                    Opcodes.AASTORE -> {
                        val arrays = possibleArrayOrigins(stack(frame, 3))
                        if (arrays.any { it.kind == Kind.ARGUMENTS } ||
                            arrays.isNotEmpty() && origin(stack(frame, 3)) !in arrays ||
                            possibleArrayOrigins(stack(frame, 1)).isNotEmpty()) return null
                    }
                    Opcodes.PUTFIELD, Opcodes.PUTSTATIC, Opcodes.ARETURN -> if (possibleArrayOrigins(stack(frame, 1)).isNotEmpty()) return null
                }
                when (instruction) {
                    is MethodInsnNode -> {
                        val count = Type.getArgumentTypes(instruction.desc).size + if (instruction.opcode == Opcodes.INVOKESTATIC) 0 else 1
                        val arrays = (1..count).flatMap { offset -> possibleArrayOrigins(stack(frame, offset)) }
                        if (arrays.isNotEmpty() && !nullCheck(instruction) &&
                            !(methodLookup(instruction) && arrays.all { it.kind == Kind.CLASS_ARRAY && it == origin(stack(frame, 1)) })) return null
                    }
                    is InvokeDynamicInsnNode -> if ((1..Type.getArgumentTypes(instruction.desc).size).any { possibleArrayOrigins(stack(frame, it)).isNotEmpty() }) return null
                }
            }
            for (instruction in instructions.filterIsInstance<MethodInsnNode>()) {
                val frame = frames[indices.getValue(instruction)] ?: return null
                when {
                    genericSuperclass(instruction) -> if (origin(stack(frame, 1)) != Origin(Kind.CLASS)) return null
                    actualArguments(instruction) -> if (origin(stack(frame, 1)) != Origin(Kind.SUPER)) return null
                    methodLookup(instruction) -> {
                        val name = origin(stack(frame, 2)) ?: return null
                        if (name.kind != Kind.TEXT) return null
                        if (name.text != "inflate") continue
                        val receiver = origin(stack(frame, 3)) ?: return null
                        if (receiver.kind != Kind.PARAMETER || receiver.index < 0) return null
                        val signature = signature(stack(frame, 1), indices.getValue(instruction)) ?: return null
                        parameters += receiver.index
                        signatures += signature
                    }
                }
            }
            return if (parameters.isEmpty()) null else Contract(parameters.toSet(), signatures.toSet())
        }

        private fun trackedArray(origin: Origin?): Boolean = origin?.kind in setOf(Kind.ARGUMENTS, Kind.CLASS_ARRAY)

        // Escape rejection needs every possible array source, including a known/unknown merge.
        // Lookup proof still requires the single exact origin computed below.
        private fun possibleArrayOrigins(value: SourceValue?, path: MutableSet<AbstractInsnNode> = hashSetOf()): Set<Origin> {
            if (value == null) return emptySet()
            val result = linkedSetOf<Origin>()
            for (instruction in value.insns) {
                if (!path.add(instruction)) continue
                try {
                    val frame = frames[indices.getValue(instruction)] ?: continue
                    when {
                        instruction is VarInsnNode && instruction.opcode == Opcodes.ALOAD ->
                            result += possibleArrayOrigins(frame.getLocal(instruction.`var`), path)
                        instruction.opcode in setOf(Opcodes.ASTORE, Opcodes.CHECKCAST, Opcodes.DUP) ->
                            result += possibleArrayOrigins(stack(frame, 1), path)
                        instruction.opcode in Opcodes.DUP_X1..Opcodes.SWAP ->
                            for (offset in 1..frame.stackSize) result += possibleArrayOrigins(stack(frame, offset), path)
                        else -> origin(instruction, hashSetOf())?.takeIf(::trackedArray)?.let(result::add)
                    }
                } finally { path.remove(instruction) }
            }
            return result
        }

        private fun nullCheck(call: MethodInsnNode): Boolean = call.opcode == Opcodes.INVOKESTATIC &&
            call.owner == "kotlin/jvm/internal/Intrinsics" &&
            (call.name == "checkNotNull" && call.desc in setOf("(Ljava/lang/Object;)V", "(Ljava/lang/Object;Ljava/lang/String;)V") ||
                call.name in setOf("checkNotNullExpressionValue", "checkNotNullParameter") && call.desc == "(Ljava/lang/Object;Ljava/lang/String;)V")

        private fun signature(value: SourceValue?, lookup: Int): String? {
            val array = origin(value) ?: return null
            if (array.kind != Kind.CLASS_ARRAY || array.index >= lookup) return null
            val allocation = frames[array.index] ?: return null
            val length = origin(stack(allocation, 1)) ?: return null
            if (length.kind != Kind.INTEGER || length.index !in setOf(1, 3)) return null
            val types = arrayOfNulls<String>(length.index)
            fun inside(label: LabelNode): Boolean = indices.getValue(label) in (array.index + 1)..lookup
            for ((index, instruction) in instructions.withIndex()) {
                val frame = frames[index] ?: continue
                if (instruction.opcode == Opcodes.AASTORE && origin(stack(frame, 3)) == array) {
                    if (index <= array.index || index >= lookup) return null
                    val slot = origin(stack(frame, 2)) ?: return null
                    val type = origin(stack(frame, 1)) ?: return null
                    if (slot.kind != Kind.INTEGER || slot.index !in types.indices || type.kind != Kind.TYPE_LITERAL || types[slot.index] != null) return null
                    types[slot.index] = type.text
                }
                val branches = when (instruction) {
                    is JumpInsnNode -> listOf(instruction.label)
                    is LookupSwitchInsnNode -> instruction.labels + instruction.dflt
                    is TableSwitchInsnNode -> instruction.labels + instruction.dflt
                    else -> emptyList()
                }
                if (branches.isNotEmpty() && (index in (array.index + 1) until lookup || branches.any(::inside))) return null
            }
            if (method.tryCatchBlocks.any { inside(it.handler) } || types.any { it == null }) return null
            val descriptor = "(" + types.joinToString("") + ")"
            return descriptor.takeIf { it in setOf("(Landroid/view/LayoutInflater;)", "(Landroid/view/LayoutInflater;Landroid/view/ViewGroup;Z)") }
        }

        private fun stack(frame: Frame<SourceValue>, offset: Int): SourceValue? =
            if (frame.stackSize >= offset) frame.getStack(frame.stackSize - offset) else null

        private fun origin(value: SourceValue?, path: MutableSet<AbstractInsnNode> = hashSetOf()): Origin? {
            if (value == null || value.insns.isEmpty()) return null
            var result: Origin? = null
            for (instruction in value.insns) {
                val candidate = origin(instruction, path) ?: return null
                if (result != null && result != candidate) return null
                result = candidate
            }
            return result
        }

        private fun origin(instruction: AbstractInsnNode, path: MutableSet<AbstractInsnNode>): Origin? {
            if (origins.containsKey(instruction)) return origins[instruction]
            if (!path.add(instruction)) return null
            val frame = frames[indices.getValue(instruction)]
            val result = try {
                if (frame == null) null else when {
                    instruction is VarInsnNode && instruction.opcode in setOf(Opcodes.ALOAD, Opcodes.ILOAD) -> {
                        val local = frame.getLocal(instruction.`var`)
                        if (instruction.opcode == Opcodes.ALOAD && instruction.`var` == 0 && local.insns.isEmpty()) Origin(Kind.THIS)
                        else origin(local, path)
                    }
                    instruction.opcode in setOf(Opcodes.ASTORE, Opcodes.ISTORE, Opcodes.CHECKCAST, Opcodes.DUP) -> origin(stack(frame, 1), path)
                    instruction.opcode in Opcodes.ICONST_M1..Opcodes.ICONST_5 -> Origin(Kind.INTEGER, instruction.opcode - Opcodes.ICONST_0)
                    instruction is IntInsnNode && instruction.opcode in setOf(Opcodes.BIPUSH, Opcodes.SIPUSH) -> Origin(Kind.INTEGER, instruction.operand)
                    instruction is LdcInsnNode -> when (val value = instruction.cst) {
                        is Int -> Origin(Kind.INTEGER, value)
                        is String -> Origin(Kind.TEXT, 0, value)
                        is Type -> Origin(Kind.TYPE_LITERAL, 0, value.descriptor)
                        else -> null
                    }
                    instruction is FieldInsnNode && instruction.opcode == Opcodes.GETSTATIC && instruction.owner == "java/lang/Boolean" &&
                        instruction.name == "TYPE" && instruction.desc == "Ljava/lang/Class;" -> Origin(Kind.TYPE_LITERAL, 0, "Z")
                    instruction is TypeInsnNode && instruction.opcode == Opcodes.ANEWARRAY && instruction.desc == "java/lang/Class" ->
                        Origin(Kind.CLASS_ARRAY, indices.getValue(instruction))
                    instruction.opcode == Opcodes.AALOAD -> {
                        val array = origin(stack(frame, 2), path)
                        val index = origin(stack(frame, 1), path)
                        if (array == Origin(Kind.ARGUMENTS) && index?.kind == Kind.INTEGER && index.index >= 0)
                            Origin(Kind.PARAMETER, index.index) else null
                    }
                    instruction is MethodInsnNode -> when {
                        instruction.opcode == Opcodes.INVOKEVIRTUAL && instruction.name == "getClass" &&
                            instruction.desc == "()Ljava/lang/Class;" && origin(stack(frame, 1), path) == Origin(Kind.THIS) -> Origin(Kind.CLASS)
                        genericSuperclass(instruction) && origin(stack(frame, 1), path) == Origin(Kind.CLASS) -> Origin(Kind.SUPER)
                        actualArguments(instruction) && origin(stack(frame, 1), path) == Origin(Kind.SUPER) -> Origin(Kind.ARGUMENTS)
                        else -> null
                    }
                    else -> null
                }
            } finally { path.remove(instruction) }
            origins[instruction] = result
            return result
        }
    }

    private fun genericSuperclass(call: MethodInsnNode): Boolean = call.opcode == Opcodes.INVOKEVIRTUAL &&
        call.owner == "java/lang/Class" && call.name == "getGenericSuperclass" && call.desc == "()Ljava/lang/reflect/Type;"
    private fun actualArguments(call: MethodInsnNode): Boolean = call.opcode == Opcodes.INVOKEINTERFACE &&
        call.owner == "java/lang/reflect/ParameterizedType" && call.name == "getActualTypeArguments" && call.desc == "()[Ljava/lang/reflect/Type;"
    private fun methodLookup(call: MethodInsnNode): Boolean = call.opcode == Opcodes.INVOKEVIRTUAL &&
        call.owner == "java/lang/Class" && call.name in setOf("getDeclaredMethod", "getMethod") &&
        call.desc == "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;"
}
