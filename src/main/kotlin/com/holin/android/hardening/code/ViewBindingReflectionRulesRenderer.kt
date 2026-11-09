package com.holin.android.hardening.code

import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.signature.SignatureReader
import org.objectweb.asm.signature.SignatureVisitor

/** Proves concrete generic ViewBinding arguments before R8 can erase generic-only classes. */
class ViewBindingReflectionRulesRenderer {
    fun render(inventory: BytecodeInventory): String {
        val classes = inventory.hierarchyClasses
        val definitions = classes.mapValues { (_, owner) -> definition(owner) }
        fun binding(name: String, seen: MutableSet<String> = hashSetOf()): Boolean = name == VIEW_BINDING ||
            (seen.add(name) && classes[name]?.let { owner ->
                (owner.interfaces + listOfNotNull(owner.superName)).any { binding(it, seen) }
            } == true)
        val bindings = sortedSetOf<String>()
        val screens = sortedSetOf<String>()
        inventory.ownedClasses.values.filter { it.access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_INTERFACE) == 0 }
            .forEach { screen ->
                var owner: BytecodeClass? = screen
                var arguments = emptyMap<String, GenericType>()
                val chain = linkedSetOf<String>()
                var hasContract = false
                while (owner != null && chain.add(owner.internalName)) {
                    val current = owner
                    val definition = definitions.getValue(current.internalName)
                    require(!current.unresolvedGenericViewBindingReflection) {
                        "unproven generic ViewBinding reflection flow: ${current.internalName}; a closed this.getClass/genericSuperclass/actualTypeArguments/inflate flow is required"
                    }
                    fun bound(type: GenericType, seen: Set<String>): Boolean = type.name?.let(::binding) == true ||
                        type.variable?.let { variable -> variable !in seen && definition.bounds[variable].orEmpty().any { bound(it, seen + variable) } } == true
                    val bindingBounds = if (current.genericViewBindingReflection) definition.bounds.filterValues { bounds ->
                        bounds.any { bound(it, emptySet()) }
                    } else emptyMap()
                    require(!current.genericViewBindingReflection || bindingBounds.isNotEmpty()) {
                        "unproven generic ViewBinding reflection bounds: ${current.internalName}"
                    }
                    require(!current.genericViewBindingReflection || current.genericViewBindingReflectionParameters.isNotEmpty() &&
                        current.genericViewBindingReflectionParameters.all { index -> definition.parameters.getOrNull(index) in bindingBounds }) {
                        "unproven generic ViewBinding reflection argument index: ${current.internalName}"
                    }
                    require(!current.genericViewBindingReflection || current.genericViewBindingReflectionParameters.all { index ->
                        val parameter = definition.parameters.getOrNull(index)
                        val resolved = parameter?.let(arguments::get)
                        resolved != null && resolved == definitions.getValue(screen.internalName).parent?.arguments?.getOrNull(index)
                    }) {
                        "unproven generic ViewBinding reflection receiver hierarchy: ${screen.internalName}; immediate superclass arguments differ from ${current.internalName}"
                    }
                    bindingBounds
                        .forEach { (parameter, _) ->
                            hasContract = true
                            val actual = arguments[parameter]
                            val name = actual?.name
                            require(name != null && name != VIEW_BINDING && actual.arguments.isEmpty() && binding(name)) {
                                "unproven generic ViewBinding reflection contract: ${screen.internalName} -> " +
                                    "${current.internalName}<$parameter>; a concrete owned Binding type is required"
                            }
                            val concrete = requireNotNull(classes[name]) { "missing generic ViewBinding bytecode: $name" }
                            require(concrete.modulePath != null) { "generic ViewBinding is not from an owned module: $name" }
                            require(current.genericViewBindingReflectionSignatures.isNotEmpty() &&
                                current.genericViewBindingReflectionSignatures.all { signature -> concrete.methods.any { method ->
                                    supportedInflate(method) && method.descriptor.substringBefore(')') + ")" == signature
                                } }) { "generic ViewBinding has no declared static inflate matching the reflection contract: $name" }
                            bindings += name
                        }
                    val parent = definition.parent
                    val parentName = parent?.name ?: current.superName
                    val parentDefinition = parentName?.let(definitions::get)
                    arguments = parentDefinition?.parameters.orEmpty().zip(parent?.arguments.orEmpty().map { it.resolve(arguments) }).toMap()
                    owner = parentName?.let(classes::get)
                }
                if (hasContract) screens += chain.filter { classes[it]?.modulePath != null }
            }
        if (bindings.isEmpty()) return ""
        return buildString {
            append("# Proven generic ViewBinding reflection contracts; names may be obfuscated.\n")
            append("-keepattributes Signature,InnerClasses,EnclosingMethod\n")
            append("-keep,allowobfuscation interface androidx.viewbinding.ViewBinding\n")
            screens.forEach { name -> append("-keep,allowobfuscation class ").append(name.replace('/', '.')).append('\n') }
            bindings.forEach { name ->
                append("-keep,allowobfuscation class ").append(name.replace('/', '.')).append('\n')
                append("-keepclassmembers class ").append(name.replace('/', '.')).append(" {\n")
                classes.getValue(name).methods.filter(::supportedInflate).sortedBy(BytecodeMethod::descriptor).forEach { method ->
                    append("    public static ").append(Type.getReturnType(method.descriptor).className).append(" inflate(")
                    append(Type.getArgumentTypes(method.descriptor).joinToString(",") { it.className }).append(");\n")
                }
                append("}\n")
            }
        }
    }

    private fun supportedInflate(method: BytecodeMethod): Boolean = method.name == "inflate" &&
        method.access and (Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC) == (Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC) &&
        Type.getReturnType(method.descriptor).descriptor == "L${method.owner};" &&
        method.descriptor.substringBefore(')') + ")" in setOf(
            "(Landroid/view/LayoutInflater;)", "(Landroid/view/LayoutInflater;Landroid/view/ViewGroup;Z)")

    private fun definition(owner: BytecodeClass): Definition {
        val parameters = arrayListOf<String>()
        val bounds = linkedMapOf<String, MutableList<GenericType>>()
        var current = ""
        var parent: GenericType? = null
        owner.genericSignature?.let { signature ->
            SignatureReader(signature).accept(object : SignatureVisitor(Opcodes.ASM9) {
                override fun visitFormalTypeParameter(name: String) { current = name; parameters += name }
                override fun visitClassBound(): SignatureVisitor = collector { bounds.getOrPut(current) { arrayListOf() }.add(it) }
                override fun visitInterfaceBound(): SignatureVisitor = visitClassBound()
                override fun visitSuperclass(): SignatureVisitor = collector { parent = it }
            })
        }
        return Definition(parameters, bounds, parent)
    }

    private fun collector(done: (GenericType) -> Unit): SignatureVisitor = object : SignatureVisitor(Opcodes.ASM9) {
        private var name: String? = null
        private val arguments = arrayListOf<GenericType>()
        override fun visitClassType(value: String) { name = value }
        override fun visitInnerClassType(value: String) { name = name + '$' + value }
        override fun visitTypeVariable(value: String) { done(GenericType(null, value, emptyList())) }
        override fun visitTypeArgument(wildcard: Char): SignatureVisitor = collector { type ->
            arguments += if (wildcard == INSTANCEOF) type else GenericType(null, null, emptyList())
        }
        override fun visitTypeArgument() { arguments += GenericType(null, null, emptyList()) }
        override fun visitArrayType(): SignatureVisitor = collector { done(GenericType(null, null, listOf(it))) }
        override fun visitBaseType(descriptor: Char) { done(GenericType(null, null, emptyList())) }
        override fun visitEnd() { done(GenericType(name, null, arguments)) }
    }

    private data class Definition(val parameters: List<String>, val bounds: Map<String, List<GenericType>>, val parent: GenericType?)
    private data class GenericType(val name: String?, val variable: String?, val arguments: List<GenericType>) {
        fun resolve(values: Map<String, GenericType>): GenericType = variable?.let { values[it] } ?: this
    }
    private companion object { const val VIEW_BINDING = "androidx/viewbinding/ViewBinding" }
}
