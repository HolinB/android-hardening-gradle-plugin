package com.holin.android.hardening.runtime

import org.objectweb.asm.ClassReader
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.analysis.Analyzer
import org.objectweb.asm.tree.analysis.SourceValue
import org.objectweb.asm.tree.analysis.SourceInterpreter

/** Tracks selected IDs and the Drawables loaded from them through the complete program graph. */
internal object RuntimeImageCodeReaders {
    fun audit(nodes: Map<String, ClassNode>, hierarchy: Map<String, ByteArray>, namespace: String,
        names: Set<String>): Map<String, Set<String>> {
        val reasons = names.associateWith { linkedSetOf<String>() }
        val types = hierarchy.mapValues { (_, bytes) -> ClassNode().also { ClassReader(bytes).accept(it, ClassReader.SKIP_CODE) } } + nodes
        val appOwner = namespace.replace('.', '/') + "/R\$drawable"
        val appSymbols = (hierarchy[appOwner]?.let { bytes -> ClassNode().also { ClassReader(bytes).accept(it, ClassReader.SKIP_CODE) } }
            ?: nodes[appOwner])?.fields.orEmpty().filter { it.name in names && it.value is Int }
        val byId = appSymbols.groupBy { it.value as Int }.mapValues { (_, fields) -> fields.mapTo(linkedSetOf()) { it.name } }
        val canonical = linkedSetOf<String>()
        (hierarchy.filterKeys { it.endsWith("/R\$drawable") }.mapValues { (_, bytes) ->
            ClassNode().also { ClassReader(bytes).accept(it, ClassReader.SKIP_CODE) }
        } + mapOf(appOwner to (types[appOwner] ?: ClassNode()))).forEach { (owner, node) ->
            node.fields.filter { it.name in names && it.value is Int && it.name in byId[it.value].orEmpty() }
                .forEach { canonical += "$owner#${it.name}" }
        }
        (names - appSymbols.mapTo(hashSetOf()) { it.name }).forEach { reasons.getValue(it) += "MISSING_VARIANT_RESOURCE_SYMBOL" }
        val methods = nodes.flatMap { (owner, node) -> node.methods.map { "$owner#${it.name}${it.desc}" to it } }.toMap()
        val fields = nodes.flatMap { (owner, node) -> node.fields.map { "$owner#${it.name}:${it.desc}" to it } }.toMap()
        val implementations = methods.keys.groupBy { it.substringAfter('#') }
        val subtypeCache = mutableMapOf<Pair<String, String>, Boolean>()
        fun subtype(owner: String, ancestor: String): Boolean = subtypeCache.getOrPut(owner to ancestor) {
            val pending = ArrayDeque<String>(); pending += owner
            val seen = hashSetOf<String>()
            var found = false
            while (pending.isNotEmpty()) {
                val current = pending.removeFirst()
                if (!seen.add(current)) continue
                if (current == ancestor) { found = true; break }
                types[current]?.let { type -> type.superName?.let(pending::addLast); type.interfaces.forEach(pending::addLast) }
            }
            found
        }
        val dispatch = mutableMapOf<String, List<String>>()
        fun targets(call: MethodInsnNode, receiver: String? = null): List<String> = dispatch.getOrPut("${call.opcode}:${call.owner}#${call.name}${call.desc}:$receiver") {
            val signature = call.name + call.desc
            val declaringOwner = generateSequence(receiver ?: call.owner) { types[it]?.superName }
                .firstOrNull { owner -> types[owner]?.methods?.any { it.name + it.desc == signature } == true }
            val declaration = declaringOwner?.let { "$it#$signature" }?.takeIf { it in methods }
            (if (receiver != null || call.opcode in setOf(Opcodes.INVOKESTATIC, Opcodes.INVOKESPECIAL)) listOfNotNull(declaration)
            else listOfNotNull(declaration) + implementations[signature].orEmpty().filter { subtype(it.substringBefore('#'), call.owner) })
                .distinct().filter { methods.getValue(it).access and Opcodes.ACC_ABSTRACT == 0 }
        }
        val externalContracts = mutableMapOf<String, Boolean>()
        fun externalContract(owner: String, signature: String): Boolean = externalContracts.getOrPut("$owner#$signature") {
            val pending = ArrayDeque<String>()
            types[owner]?.let { it.superName?.let(pending::addLast); it.interfaces.forEach(pending::addLast) }
            val seen = hashSetOf<String>()
            var external = false
            while (pending.isNotEmpty()) {
                val ancestor = pending.removeFirst()
                if (!seen.add(ancestor)) continue
                types[ancestor]?.let { type ->
                    if (ancestor !in nodes && type.methods.any { it.name + it.desc == signature }) external = true
                    type.superName?.let(pending::addLast); type.interfaces.forEach(pending::addLast)
                }
            }
            external
        }
        fun dispatchClosed(call: MethodInsnNode, destinations: List<String>, receiver: String?): Boolean {
            if (destinations.isEmpty() || destinations.any { methods.getValue(it).access and Opcodes.ACC_NATIVE != 0 }) return false
            if (call.opcode in setOf(Opcodes.INVOKESTATIC, Opcodes.INVOKESPECIAL)) return true
            if (receiver != null) return true
            if (call.owner !in nodes || call.opcode == Opcodes.INVOKEINTERFACE || externalContract(call.owner, call.name + call.desc)) return false
            return nodes.getValue(call.owner).access and Opcodes.ACC_FINAL != 0 || destinations.all {
                methods.getValue(it).access and (Opcodes.ACC_FINAL or Opcodes.ACC_PRIVATE) != 0
            }
        }
        fun forwardingGetter(owner: String, signature: String): Boolean = when (owner) {
            "androidx/core/content/ContextCompat" -> signature == "getDrawable(Landroid/content/Context;I)Landroid/graphics/drawable/Drawable;"
            "androidx/core/content/res/ResourcesCompat" -> signature in setOf(
                "getDrawable(Landroid/content/res/Resources;ILandroid/content/res/Resources\$Theme;)Landroid/graphics/drawable/Drawable;",
                "getDrawableForDensity(Landroid/content/res/Resources;IILandroid/content/res/Resources\$Theme;)Landroid/graphics/drawable/Drawable;")
            else -> false
        }
        fun inheritsFrameworkMethod(owner: String, platform: String, signature: String): Boolean {
            var current: String? = owner
            val seen = hashSetOf<String>()
            while (current != null && seen.add(current)) {
                if (current == platform) return true
                val type = types[current] ?: return false
                if (type.methods.any { it.name + it.desc == signature }) return false
                current = type.superName
            }
            return false
        }
        val externalDeclarations = types.filterKeys { it !in nodes }.flatMap { (owner, type) ->
            type.methods.filter { it.access and (Opcodes.ACC_STATIC or Opcodes.ACC_PRIVATE) == 0 }.map { it.name + it.desc to owner }
        }.groupBy({ it.first }, { it.second })
        fun hasExternalOverride(call: MethodInsnNode, receiver: String?): Boolean = call.opcode !in setOf(Opcodes.INVOKESTATIC, Opcodes.INVOKESPECIAL) &&
            externalDeclarations[call.name + call.desc].orEmpty().any { owner -> owner != call.owner && subtype(owner, call.owner) &&
                (receiver == null || subtype(receiver, owner)) }
        val receiverFields = fields.filterValues { it.access and (Opcodes.ACC_PRIVATE or Opcodes.ACC_FINAL) == (Opcodes.ACC_PRIVATE or Opcodes.ACC_FINAL) &&
            Type.getType(it.desc).sort == Type.OBJECT }
        data class ReceiverWrite(val owner: String, val method: MethodNode, val instruction: FieldInsnNode)
        val receiverWrites = linkedMapOf<String, MutableList<ReceiverWrite>>()
        nodes.forEach { (owner, node) -> node.methods.forEach { method -> method.instructions.forEach { instruction ->
            if (instruction is FieldInsnNode && instruction.opcode in setOf(Opcodes.PUTFIELD, Opcodes.PUTSTATIC)) {
                val key = "${instruction.owner}#${instruction.name}:${instruction.desc}"
                if (key in receiverFields) receiverWrites.getOrPut(key) { arrayListOf() }.add(ReceiverWrite(owner, method, instruction))
            }
        } } }
        val allocationFacts = java.util.IdentityHashMap<MethodNode, Map<FieldInsnNode, String?>>()
        val receiverProofs = mutableMapOf<String, String?>()
        fun fieldReceiver(key: String): String? {
            if (key in receiverProofs) return receiverProofs[key]
            val writes = receiverWrites[key].orEmpty()
            val initializer = if (receiverFields[key]?.access?.and(Opcodes.ACC_STATIC) != 0) "<clinit>" else "<init>"
            val allocations = writes.map { write ->
                if (write.owner != write.instruction.owner || write.method.name != initializer) null else {
                    val facts = allocationFacts.getOrPut(write.method) {
                        val frames = runCatching { Analyzer(object : SourceInterpreter(Opcodes.ASM9) {
                            override fun copyOperation(instruction: AbstractInsnNode, value: SourceValue): SourceValue = value
                            override fun unaryOperation(instruction: AbstractInsnNode, value: SourceValue): SourceValue? =
                                if (instruction.opcode == Opcodes.CHECKCAST) value else super.unaryOperation(instruction, value)
                        }).analyze(write.owner, write.method) }.getOrNull()
                        write.method.instructions.filterIsInstance<FieldInsnNode>().filter { it.opcode in setOf(Opcodes.PUTFIELD, Opcodes.PUTSTATIC) }
                            .associateWith { instruction ->
                                val frame = frames?.get(write.method.instructions.indexOf(instruction))
                                val sources = frame?.takeIf { it.stackSize > 0 }?.let { it.getStack(it.stackSize - 1).insns }.orEmpty()
                                val allocated = sources.mapNotNull { (it as? TypeInsnNode)?.takeIf { it.opcode == Opcodes.NEW }?.desc }.distinct()
                                allocated.singleOrNull()?.takeIf { type -> sources.isNotEmpty() && sources.all { it is TypeInsnNode && it.opcode == Opcodes.NEW } &&
                                    type in nodes && nodes.getValue(type).access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_INTERFACE) == 0 }
                            }
                    }
                    facts[write.instruction]
                }
            }
            val receiver = allocations.filterNotNull().distinct().singleOrNull()?.takeIf { allocations.all { it != null } }
            receiverProofs[key] = receiver
            return receiver
        }
        fun exactReceiver(value: SourceValue, declared: String): String? {
            if (value.insns.isEmpty()) return null
            val receivers = value.insns.map { instruction -> when (instruction) {
                is TypeInsnNode -> instruction.takeIf { it.opcode == Opcodes.NEW }?.desc
                is FieldInsnNode -> instruction.takeIf { it.opcode in setOf(Opcodes.GETFIELD, Opcodes.GETSTATIC) }
                    ?.let { fieldReceiver("${it.owner}#${it.name}:${it.desc}") }
                else -> null
            } }
            val receiver = receivers.filterNotNull().distinct().singleOrNull() ?: return null
            return receiver.takeIf { receivers.all { it != null } && receiver in nodes && subtype(receiver, declared) }
        }
        val origins = java.util.IdentityHashMap<AbstractInsnNode, Flow>()
        nodes.forEach { (owner, node) ->
            if (owner.substringAfterLast('/').startsWith("R$")) return@forEach
            node.methods.forEach { method -> method.instructions.forEach { instruction ->
                when (instruction) {
                    is FieldInsnNode -> if (instruction.opcode == Opcodes.GETSTATIC && instruction.owner.endsWith("/R\$drawable") && instruction.name in names) {
                        origins[instruction] = Flow(setOf(instruction.name), emptySet())
                        if ("${instruction.owner}#${instruction.name}" !in canonical) reasons.getValue(instruction.name) += "UNPROVEN_RESOURCE_SYMBOL_OWNER:${instruction.owner}"
                    }
                    is LdcInsnNode -> {
                        byId[instruction.cst]?.let { origins[instruction] = Flow(it, emptySet()) }
                        if (instruction.cst is String && instruction.cst in names) reasons.getValue(instruction.cst as String) += "DYNAMIC_IMAGE_NAME_REFERENCE:$owner#${method.name}"
                    }
                }
            } }
        }
        val dynamic = java.util.IdentityHashMap<AbstractInsnNode, Flow>()
        val fieldFlows = linkedMapOf<String, Flow>()
        val returnFlows = linkedMapOf<String, Flow>()
        val argumentFlows = linkedMapOf<String, MutableMap<Int, Flow>>()
        val markers = linkedMapOf<String, LabelNode>()
        fun value(value: SourceValue): Flow = value.insns.fold(Flow.EMPTY) { result, instruction ->
            var next = result + (origins[instruction] ?: Flow.EMPTY) + (dynamic[instruction] ?: Flow.EMPTY)
            if (instruction is FieldInsnNode) next += fieldFlows["${instruction.owner}#${instruction.name}:${instruction.desc}"] ?: Flow.EMPTY
            if (instruction is MethodInsnNode) targets(instruction).forEach { next += returnFlows[it] ?: Flow.EMPTY }
            next
        }
        fun flows(values: List<SourceValue>): Flow = values.fold(Flow.EMPTY) { result, item -> result + value(item) }
        fun merge(map: MutableMap<String, Flow>, key: String, flow: Flow) { if (!flow.empty) map[key] = (map[key] ?: Flow.EMPTY) + flow }
        fun size(): Int = fieldFlows.values.sumOf(Flow::size) + returnFlows.values.sumOf(Flow::size) +
            argumentFlows.values.sumOf { it.values.sumOf(Flow::size) } + dynamic.values.sumOf(Flow::size)
        var previous: Int
        do {
            previous = size()
            val relevantSignatures = returnFlows.keys.mapTo(hashSetOf()) { it.substringAfter('#') }
            nodes.forEach { (owner, node) -> node.methods.forEach methodLoop@{ method ->
                val identity = "$owner#${method.name}${method.desc}"
                if (method.instructions.size() == 0 || (argumentFlows[identity].isNullOrEmpty() && method.instructions.none {
                    it in origins || it is FieldInsnNode && "${it.owner}#${it.name}:${it.desc}" in fieldFlows ||
                        it is MethodInsnNode && it.name + it.desc in relevantSignatures
                })) return@methodLoop
                fun deny(flow: Flow, reason: String) { (flow.ids + flow.drawables).forEach { reasons.getValue(it) += "$reason:$identity" } }
                fun publish(instruction: AbstractInsnNode, flow: Flow) { if (!flow.empty) dynamic[instruction] = (dynamic[instruction] ?: Flow.EMPTY) + flow }
                fun forward(destinations: List<String>, values: List<SourceValue>) {
                    destinations.forEach { destination ->
                        val slots = argumentFlows.getOrPut(destination) { linkedMapOf() }
                        var local = 0
                        values.forEach { item ->
                            val selected = value(item)
                            if (!selected.empty) slots[local] = (slots[local] ?: Flow.EMPTY) + selected
                            local += item.size
                        }
                    }
                }
                val interpreter = object : SourceInterpreter(Opcodes.ASM9) {
                    override fun newParameterValue(isInstanceMethod: Boolean, local: Int, type: Type): SourceValue {
                        val flow = argumentFlows[identity]?.get(local) ?: return super.newParameterValue(isInstanceMethod, local, type)
                        val marker = markers.getOrPut("$identity:$local") { LabelNode() }
                        dynamic[marker] = flow
                        return SourceValue(type.size, marker)
                    }
                    override fun copyOperation(instruction: AbstractInsnNode, item: SourceValue): SourceValue = item
                    private fun store(instruction: FieldInsnNode, flow: Flow) {
                        val key = "${instruction.owner}#${instruction.name}:${instruction.desc}"
                        val field = fields[key]
                        if (field == null || field.access and Opcodes.ACC_PRIVATE == 0) deny(flow, "EXTERNAL_IMAGE_FIELD")
                        else if (flow.drawables.isNotEmpty() && instruction.desc !in setOf("Landroid/graphics/drawable/Drawable;", "Ljava/lang/Object;")) deny(flow, "DRAWABLE_FIELD_TYPE_DEPENDENCY")
                        else merge(fieldFlows, key, flow)
                    }
                    override fun unaryOperation(instruction: AbstractInsnNode, item: SourceValue): SourceValue? {
                        val flow = value(item)
                        when {
                            instruction.opcode in setOf(Opcodes.IRETURN, Opcodes.ARETURN, Opcodes.IFNULL, Opcodes.IFNONNULL) -> Unit
                            instruction.opcode == Opcodes.PUTSTATIC && instruction is FieldInsnNode -> store(instruction, flow)
                            instruction.opcode == Opcodes.CHECKCAST && instruction is TypeInsnNode -> {
                                if (flow.ids.isNotEmpty() || flow.drawables.isNotEmpty() && instruction.desc !in setOf("android/graphics/drawable/Drawable", "java/lang/Object")) deny(flow, "DRAWABLE_TYPE_DEPENDENCY")
                                publish(instruction, flow)
                            }
                            instruction.opcode == Opcodes.INSTANCEOF -> deny(flow, "DRAWABLE_TYPE_DEPENDENCY")
                            !flow.empty -> deny(flow, "UNSUPPORTED_IMAGE_VALUE_OPERATION")
                        }
                        return super.unaryOperation(instruction, item)
                    }
                    override fun binaryOperation(instruction: AbstractInsnNode, first: SourceValue, second: SourceValue): SourceValue? {
                        if (instruction is FieldInsnNode && instruction.opcode == Opcodes.PUTFIELD) store(instruction, value(second))
                        else if (instruction.opcode !in setOf(Opcodes.IF_ACMPEQ, Opcodes.IF_ACMPNE)) deny(flows(listOf(first, second)), "UNSUPPORTED_IMAGE_VALUE_OPERATION")
                        return super.binaryOperation(instruction, first, second)
                    }
                    override fun ternaryOperation(instruction: AbstractInsnNode, first: SourceValue, second: SourceValue, third: SourceValue): SourceValue? {
                        deny(flows(listOf(first, second, third)), "UNRESOLVED_IMAGE_CONTAINER")
                        return super.ternaryOperation(instruction, first, second, third)
                    }
                    override fun returnOperation(instruction: AbstractInsnNode, item: SourceValue, expected: SourceValue) {
                        val flow = value(item)
                        if (!flow.empty && (externalContract(owner, method.name + method.desc) ||
                            method.access and (Opcodes.ACC_PUBLIC or Opcodes.ACC_PROTECTED) != 0) &&
                            !(method.access and Opcodes.ACC_STATIC != 0 && forwardingGetter(owner, method.name + method.desc))) {
                            deny(flow, "EXTERNAL_IMAGE_RETURN")
                        }
                        merge(returnFlows, identity, flow)
                        super.returnOperation(instruction, item, expected)
                    }
                    override fun naryOperation(instruction: AbstractInsnNode, values: MutableList<out SourceValue>): SourceValue? {
                        val flow = flows(values)
                        if (!flow.empty) {
                            val call = instruction as? MethodInsnNode
                            if (call == null) deny(flow, "UNRESOLVED_DYNAMIC_IMAGE_READER")
                            else {
                                val receiver = if (call.opcode in setOf(Opcodes.INVOKESTATIC, Opcodes.INVOKESPECIAL)) null
                                    else values.firstOrNull()?.let { exactReceiver(it, call.owner) }
                                val destinations = targets(call, receiver)
                                val signature = call.name + call.desc
                                val id = values.getOrNull(1)?.let(::value) ?: Flow.EMPTY
                                val getter = call.opcode != Opcodes.INVOKESTATIC &&
                                    ((signature == "getDrawable(I)Landroid/graphics/drawable/Drawable;" &&
                                        inheritsFrameworkMethod(call.owner, "android/content/Context", signature)) ||
                                        (call.owner == "android/content/res/Resources" && signature in PLATFORM_GETTERS))
                                val idSink = (signature == "setBackgroundResource(I)V" && inheritsFrameworkMethod(call.owner, "android/view/View", signature)) ||
                                    (signature == "setImageResource(I)V" && inheritsFrameworkMethod(call.owner, "android/widget/ImageView", signature))
                                val drawableSink = call.desc == "(Landroid/graphics/drawable/Drawable;)V" &&
                                    ((call.name in setOf("setBackground", "setBackgroundDrawable") && inheritsFrameworkMethod(call.owner, "android/view/View", signature)) ||
                                        call.name == "setImageDrawable" && inheritsFrameworkMethod(call.owner, "android/widget/ImageView", signature))
                                when {
                                    (getter || idSink) && flow.ids == id.ids && flow.drawables.isEmpty() &&
                                        values.indices.all { it == 1 || value(values[it]).empty } -> {
                                        if (hasExternalOverride(call, receiver) || destinations.any { methods.getValue(it).access and Opcodes.ACC_NATIVE != 0 })
                                            deny(flow, "UNCLOSED_IMAGE_READER:${call.owner}#${call.name}${call.desc}")
                                        else forward(destinations, values)
                                        if (getter) publish(call, Flow(emptySet(), flow.ids))
                                    }
                                    drawableSink && flow.ids.isEmpty() &&
                                        call.opcode != Opcodes.INVOKESTATIC && value(values.first()).empty -> {
                                        if (hasExternalOverride(call, receiver) || destinations.any { methods.getValue(it).access and Opcodes.ACC_NATIVE != 0 })
                                            deny(flow, "UNCLOSED_IMAGE_READER:${call.owner}#${call.name}${call.desc}")
                                        else forward(destinations, values)
                                    }
                                    flow.ids.isEmpty() && call.opcode == Opcodes.INVOKESTATIC && call.owner == "kotlin/jvm/internal/Intrinsics" &&
                                        signature in NULL_CHECKS && values.drop(1).all { value(it).empty } ->
                                        if (Type.getReturnType(call.desc).sort == Type.OBJECT) publish(call, flow) else Unit
                                    flow.ids.isEmpty() && call.opcode != Opcodes.INVOKESTATIC && values.drop(1).all { value(it).empty } &&
                                        ((call.owner == "android/graphics/drawable/Drawable" && signature in DRAWABLE_RECEIVER_CALLS) ||
                                            (call.owner == "android/graphics/drawable/Drawable\$ConstantState" && signature in STATE_RECEIVER_CALLS)) -> {
                                        if (Type.getReturnType(call.desc).sort == Type.OBJECT && Type.getReturnType(call.desc).internalName in setOf("android/graphics/drawable/Drawable", "android/graphics/drawable/Drawable\$ConstantState")) publish(call, flow)
                                    }
                                    dispatchClosed(call, destinations, receiver) -> forward(destinations, values)
                                    else -> deny(flow, "UNCLOSED_IMAGE_READER:${call.owner}#${call.name}${call.desc}")
                                }
                            }
                        }
                        return super.naryOperation(instruction, values)
                    }
                }
                Analyzer(interpreter).analyze(owner, method)
            } }
        } while (size() != previous)
        return reasons
    }

    private val PLATFORM_GETTERS = setOf("getDrawable(I)Landroid/graphics/drawable/Drawable;",
        "getDrawable(ILandroid/content/res/Resources\$Theme;)Landroid/graphics/drawable/Drawable;",
        "getDrawableForDensity(II)Landroid/graphics/drawable/Drawable;",
        "getDrawableForDensity(IILandroid/content/res/Resources\$Theme;)Landroid/graphics/drawable/Drawable;")
    private val NULL_CHECKS = setOf("checkNotNull(Ljava/lang/Object;)V", "checkNotNull(Ljava/lang/Object;Ljava/lang/String;)V",
        "checkNotNullExpressionValue(Ljava/lang/Object;Ljava/lang/String;)V", "checkNotNullParameter(Ljava/lang/Object;Ljava/lang/String;)V")
    // A Drawable may be a receiver of these framework operations. A protected object
    // passed as any argument, callback registration, or another method stays unclosed.
    private val DRAWABLE_RECEIVER_CALLS = setOf("draw(Landroid/graphics/Canvas;)V", "setAlpha(I)V", "getAlpha()I",
        "setColorFilter(Landroid/graphics/ColorFilter;)V", "setColorFilter(ILandroid/graphics/PorterDuff\$Mode;)V", "clearColorFilter()V",
        "getColorFilter()Landroid/graphics/ColorFilter;", "setTint(I)V", "setTintList(Landroid/content/res/ColorStateList;)V",
        "setTintMode(Landroid/graphics/PorterDuff\$Mode;)V", "setTintBlendMode(Landroid/graphics/BlendMode;)V",
        "setBounds(IIII)V", "setBounds(Landroid/graphics/Rect;)V", "getBounds()Landroid/graphics/Rect;",
        "copyBounds()Landroid/graphics/Rect;", "copyBounds(Landroid/graphics/Rect;)V", "getDirtyBounds()Landroid/graphics/Rect;",
        "setState([I)Z", "getState()[I", "isStateful()Z", "hasFocusStateSpecified()Z", "setLevel(I)Z", "getLevel()I",
        "setVisible(ZZ)Z", "isVisible()Z", "setLayoutDirection(I)Z", "getLayoutDirection()I", "setAutoMirrored(Z)V", "isAutoMirrored()Z",
        "setDither(Z)V", "setFilterBitmap(Z)V", "isFilterBitmap()Z", "getOpacity()I", "getIntrinsicWidth()I", "getIntrinsicHeight()I",
        "getMinimumWidth()I", "getMinimumHeight()I", "getPadding(Landroid/graphics/Rect;)Z", "getOutline(Landroid/graphics/Outline;)V",
        "setHotspot(FF)V", "setHotspotBounds(IIII)V", "getHotspotBounds(Landroid/graphics/Rect;)V", "jumpToCurrentState()V",
        "setChangingConfigurations(I)V", "getChangingConfigurations()I", "applyTheme(Landroid/content/res/Resources\$Theme;)V", "canApplyTheme()Z",
        "mutate()Landroid/graphics/drawable/Drawable;", "getCurrent()Landroid/graphics/drawable/Drawable;",
        "getConstantState()Landroid/graphics/drawable/Drawable\$ConstantState;")
    private val STATE_RECEIVER_CALLS = setOf("newDrawable()Landroid/graphics/drawable/Drawable;",
        "newDrawable(Landroid/content/res/Resources;)Landroid/graphics/drawable/Drawable;",
        "newDrawable(Landroid/content/res/Resources;Landroid/content/res/Resources\$Theme;)Landroid/graphics/drawable/Drawable;",
        "getChangingConfigurations()I", "canApplyTheme()Z")

    private data class Flow(val ids: Set<String>, val drawables: Set<String>) {
        val empty: Boolean get() = ids.isEmpty() && drawables.isEmpty()
        val size: Int get() = ids.size + drawables.size
        operator fun plus(other: Flow): Flow = if (other.empty) this else if (empty) other else Flow(ids + other.ids, drawables + other.drawables)
        companion object { val EMPTY = Flow(emptySet(), emptySet()) }
    }
}
