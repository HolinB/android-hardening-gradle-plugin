package com.holin.android.hardening.code

import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type

/** Excludes names that a supported R8 keep rule provably prevents from being obfuscated. */
internal class R8ClassMemberKeepContractAnalyzer {
    fun exclusions(bytecode: BytecodeInventory, effectiveRules: String): List<CodeExclusion> =
        parseContracts(effectiveRules).flatMap { contract ->
            bytecode.ownedClasses.values.asSequence()
                .filter { owner -> contract.matchesOwner(owner, bytecode) }
                .flatMap { owner -> contract.exclusions(owner, bytecode).asSequence() }
                .toList()
        }.groupBy(CodeExclusion::key)
            .values
            .map { candidates -> candidates.minBy(CodeExclusion::evidence) }
            .sortedWith(compareBy({ it.key.canonicalIdentity }, { it.key.kind.name }))

    private fun parseContracts(effectiveRules: String): List<ClassMemberKeepContract> {
        val rules = stripComments(effectiveRules)
        return CLASS_RULE.findAll(rules).mapNotNull { match ->
            val directive = match.groupValues[1]
            val modifiers = directive.split(',').drop(1)
            if (modifiers.any { it == "allowobfuscation" || it !in SUPPORTED_MODIFIERS }) return@mapNotNull null
            val ownerTokens = match.groupValues[2].trim().split(WHITESPACE).filter(String::isNotEmpty)
            val annotations = ownerTokens.filter { it.startsWith('@') }.map { it.removePrefix("@") }
            if (annotations.any { !CLASS_PATTERN.matches(it) }) return@mapNotNull null
            val classAccess = accessTokens(ownerTokens.filterNot { it.startsWith('@') }.joinToString(" "), CLASS_ACCESS_TOKENS)
                ?: return@mapNotNull null
            val preceding = rules.substring(0, match.range.first)
            val condition = IF_RULE.find(preceding)?.groupValues?.get(1)
            val rawPatterns = match.groupValues[4].split(',').map(String::trim)
            val precedingDirective = DIRECTIVE.findAll(preceding).lastOrNull()?.groupValues?.get(1)
            if (precedingDirective == "if" && (condition !in setOf("*", "**") || rawPatterns != listOf("<1>"))) return@mapNotNull null
            // <1> refers to the exact class captured by the immediately preceding simple -if.
            // Unsupported conditional forms are never interpreted as unconditional rules.
            val classPatterns = rawPatterns.map { if (it == "<1>" && condition != null) condition else it }
            if (classPatterns.isEmpty() || classPatterns.any { !CLASS_PATTERN.matches(it) }) return@mapNotNull null
            val relation = match.groupValues[5].ifBlank { null }
            val ancestorPattern = match.groupValues[6].ifBlank { null }
            if (relation != null && (ancestorPattern == null || !CLASS_PATTERN.matches(ancestorPattern))) return@mapNotNull null
            val clauses = match.groupValues[7].split(';').map(String::trim).filter(String::isNotEmpty)
            val members = clauses.mapNotNull(::memberContract)
            val conditionalMembers = directive.substringBefore(',') in setOf("-keepclasseswithmembers", "-keepclasseswithmembernames")
            if (conditionalMembers && (members.size != clauses.size || members.isEmpty())) return@mapNotNull null
            ClassMemberKeepContract(match.value.substringBefore('{').trim().replace(WHITESPACE, " "),
                classAccess, annotations, match.groupValues[3], classPatterns, relation, ancestorPattern,
                "includedescriptorclasses" in modifiers, members, conditionalMembers)
        }.toList()
    }

    private fun memberContract(clause: String): MemberKeepContract? {
        if (clause == "*") return MemberKeepContract(clause, MemberKind.ALL, emptySet(), null, null, null)
        val tokens = clause.split(WHITESPACE)
        val annotation = tokens.firstOrNull()?.takeIf { it.startsWith('@') }?.removePrefix("@")
        if (annotation != null && !CLASS_PATTERN.matches(annotation)) return null
        val body = if (annotation == null) clause else tokens.drop(1).joinToString(" ")
        val kind = when {
            body.endsWith("<fields>") -> MemberKind.FIELD
            body.endsWith("<methods>") -> MemberKind.METHOD
            "<init>(" in body -> MemberKind.CONSTRUCTOR
            '(' !in body && body.split(WHITESPACE).size >= 2 -> MemberKind.FIELD
            else -> return null
        }
        val accessPart: String
        var name: String? = null
        var type: String? = null
        if (kind == MemberKind.CONSTRUCTOR) {
            if (!body.endsWith("<init>(...)") && !body.endsWith("<init>()")) return null
            accessPart = body.substringBefore("<init>").trim()
            name = if (body.endsWith("<init>()")) "()V" else null
        } else if (body.endsWith("<fields>") || body.endsWith("<methods>")) {
            accessPart = body.substringBefore('<').trim()
        } else {
            val parts = body.split(WHITESPACE)
            name = parts.last()
            type = parts[parts.size - 2]
            if (!Regex("[A-Za-z_$][A-Za-z0-9_$*?]*").matches(name)) return null
            accessPart = parts.dropLast(2).joinToString(" ")
        }
        val access = accessTokens(accessPart, if (kind == MemberKind.FIELD) FIELD_ACCESS_TOKENS else METHOD_ACCESS_TOKENS) ?: return null
        return MemberKeepContract(clause, kind, access, annotation, name, type)
    }

    private fun stripComments(rules: String): String = rules.lineSequence().joinToString("\n") { line ->
        line.substringBefore('#')
    }

    private fun accessTokens(value: String, supported: Set<String>): Set<String>? {
        val tokens = value.trim().split(WHITESPACE).filter(String::isNotEmpty)
        if (tokens.any { token -> token.startsWith('@') || token !in supported }) return null
        return tokens.toSet()
    }

    private data class ClassMemberKeepContract(
        val header: String,
        val classAccess: Set<String>,
        val annotations: List<String>,
        val classKind: String,
        val classPatterns: List<String>,
        val relation: String?,
        val ancestorPattern: String?,
        val includeDescriptorClasses: Boolean,
        val members: List<MemberKeepContract>,
        val conditionalMembers: Boolean,
    ) {
        fun matchesOwner(owner: BytecodeClass, bytecode: BytecodeInventory): Boolean {
            if (!matchesAccess(owner.access, classAccess) || !matchesKind(owner.access)) return false
            if (annotations.any { pattern -> owner.annotations.none { matchesClassPattern(pattern, it.removePrefix("L").removeSuffix(";")) } }) return false
            if (conditionalMembers && members.any { member ->
                owner.fields.none(member::matchesField) && owner.methods.none(member::matchesMethod)
            }) return false
            if (classPatterns.none { pattern -> matchesClassPattern(pattern, owner.internalName) }) return false
            val ancestor = ancestorPattern ?: return relation == null
            return matchesHierarchy(owner, ancestor, bytecode)
        }

        fun exclusions(owner: BytecodeClass, bytecode: BytecodeInventory): List<CodeExclusion> = buildList {
            val matchingFields = owner.fields.filter { field -> members.any { contract -> contract.matchesField(field) } }
            val matchingMethods = owner.methods.filter { method -> members.any { contract -> contract.matchesMethod(method) } }
            add(exclusion(classKey(owner), "class name"))
            matchingFields.forEach { field -> add(exclusion(fieldKey(field), "field ${field.name}")) }
            matchingMethods.forEach { method -> add(exclusion(methodKey(method), "method ${method.name}${method.descriptor}")) }
            if (includeDescriptorClasses) {
                (matchingFields.map(BytecodeField::descriptor) + matchingMethods.map(BytecodeMethod::descriptor))
                    .asSequence()
                    .flatMap { descriptor -> descriptorClassNames(descriptor).asSequence() }
                    .distinct()
                    .mapNotNull(bytecode.ownedClasses::get)
                    .forEach { descriptorOwner ->
                        add(exclusion(classKey(descriptorOwner), "descriptor class ${descriptorOwner.internalName}"))
                    }
            }
        }

        private fun exclusion(key: CodeSymbolKey, matched: String) = CodeExclusion(
            key,
            CodeExclusionReason.R8_CLASS_MEMBER_KEEP_RULE,
            "R8 class/member keep-rule contract $header: matched $matched",
        )

        private fun matchesKind(access: Int): Boolean = when (classKind) {
            // ProGuard's "class" keyword matches classes and interfaces.
            "class" -> true
            "interface" -> access and Opcodes.ACC_INTERFACE != 0
            "@interface" -> access and Opcodes.ACC_ANNOTATION != 0
            "enum" -> access and Opcodes.ACC_ENUM != 0
            else -> false
        }
    }

    private data class MemberKeepContract(
        val clause: String,
        val kind: MemberKind,
        val access: Set<String>,
        val annotation: String?,
        val name: String?,
        val type: String?,
    ) {
        private fun annotated(values: Set<String>): Boolean = annotation == null || values.any {
            matchesClassPattern(annotation, it.removePrefix("L").removeSuffix(";"))
        }
        fun matchesField(field: BytecodeField): Boolean = kind in setOf(MemberKind.ALL, MemberKind.FIELD) &&
            matchesAccess(field.access, access) && annotated(field.annotations) &&
            (name == null || matchesClassPattern(name, field.name)) &&
            (type == null || type == "***" || type in setOf("**", "*") && field.descriptor.startsWith("L") || Type.getType(field.descriptor).className == type)

        fun matchesMethod(method: BytecodeMethod): Boolean =
            (kind == MemberKind.ALL || kind == MemberKind.METHOD && method.name !in setOf("<init>", "<clinit>") ||
                kind == MemberKind.CONSTRUCTOR && method.name == "<init>" && (name == null || name == method.descriptor)) &&
                matchesAccess(method.access, access) && annotated(method.annotations)
    }

    private enum class MemberKind { ALL, FIELD, METHOD, CONSTRUCTOR }

    private companion object {
        val WHITESPACE = Regex("\\s+")
        val DIRECTIVE = Regex("""(?m)^\s*-([a-z]+)\b""")
        val IF_RULE = Regex("""-if\s+class\s+([^\s{]+)\s*\z""")
        val CLASS_RULE = Regex(
            """(?ms)^\s*(-keep(?:names|classeswithmembers|classeswithmembernames)?(?:,[a-z]+)*)\s+((?:(?:!?[a-z]+|@\S+)\s+)*)""" +
                """(class|@interface|interface|enum)\s+([^\s{]+(?:\s*,\s*[^\s{]+)*)""" +
                """(?:\s+(extends|implements)\s+([^\s,{]+))?\s*(?:\{([^}]*)})?""",
        )
        val CLASS_PATTERN = Regex("[A-Za-z_][A-Za-z0-9_.$*?]*(?:\\.[A-Za-z0-9_.$*?]+)*|\\*\\*?")
        val SUPPORTED_MODIFIERS = setOf(
            "allowoptimization",
            "allowshrinking",
            "includedescriptorclasses",
            "includecode",
        )
        val CLASS_ACCESS_TOKENS = accessTokenSet(
            "public",
            "private",
            "protected",
            "final",
            "abstract",
            "synthetic",
        )
        val FIELD_ACCESS_TOKENS = accessTokenSet(
            "public",
            "private",
            "protected",
            "static",
            "final",
            "transient",
            "volatile",
            "synthetic",
            "enum",
        )
        val METHOD_ACCESS_TOKENS = accessTokenSet(
            "public",
            "private",
            "protected",
            "static",
            "final",
            "synchronized",
            "bridge",
            "varargs",
            "native",
            "abstract",
            "strict",
            "synthetic",
        )

        fun accessTokenSet(vararg tokens: String): Set<String> = buildSet {
            tokens.forEach { token ->
                add(token)
                add("!$token")
            }
        }

        fun matchesAccess(access: Int, tokens: Set<String>): Boolean = tokens.all { token ->
            val negated = token.startsWith('!')
            val flag = when (token.removePrefix("!")) {
                "public" -> Opcodes.ACC_PUBLIC
                "private" -> Opcodes.ACC_PRIVATE
                "protected" -> Opcodes.ACC_PROTECTED
                "static" -> Opcodes.ACC_STATIC
                "final" -> Opcodes.ACC_FINAL
                "transient" -> Opcodes.ACC_TRANSIENT
                "volatile" -> Opcodes.ACC_VOLATILE
                "synthetic" -> Opcodes.ACC_SYNTHETIC
                "enum" -> Opcodes.ACC_ENUM
                "abstract" -> Opcodes.ACC_ABSTRACT
                "synchronized" -> Opcodes.ACC_SYNCHRONIZED
                "bridge" -> Opcodes.ACC_BRIDGE
                "varargs" -> Opcodes.ACC_VARARGS
                "native" -> Opcodes.ACC_NATIVE
                "strict" -> Opcodes.ACC_STRICT
                else -> return@all false
            }
            val present = access and flag != 0
            if (negated) !present else present
        }

        fun matchesHierarchy(owner: BytecodeClass, pattern: String, bytecode: BytecodeInventory): Boolean {
            val pending = ArrayDeque<String>()
            owner.superName?.let(pending::addLast)
            owner.interfaces.forEach(pending::addLast)
            val visited = mutableSetOf<String>()
            while (pending.isNotEmpty()) {
                val name = pending.removeFirst()
                if (!visited.add(name)) continue
                if (matchesClassPattern(pattern, name)) return true
                bytecode.hierarchyClasses[name]?.let { ancestor ->
                    ancestor.superName?.let(pending::addLast)
                    ancestor.interfaces.forEach(pending::addLast)
                }
            }
            return false
        }

        fun matchesClassPattern(pattern: String, internalName: String): Boolean {
            if (pattern == "*" || pattern == "**") return true
            val dottedName = internalName.replace('/', '.')
            val expression = buildString {
                append('^')
                var index = 0
                while (index < pattern.length) {
                    when (val character = pattern[index]) {
                        '*' -> {
                            if (index + 1 < pattern.length && pattern[index + 1] == '*') {
                                append(".*")
                                index++
                            } else {
                                append("[^.]*")
                            }
                        }
                        '?' -> append("[^.]")
                        '.', '$' -> append('\\').append(character)
                        else -> append(character)
                    }
                    index++
                }
                append('$')
            }
            return Regex(expression).matches(dottedName)
        }

        fun descriptorClassNames(descriptor: String): Set<String> {
            val names = linkedSetOf<String>()
            fun collect(type: Type) {
                when (type.sort) {
                    Type.OBJECT -> names += type.internalName
                    Type.ARRAY -> collect(type.elementType)
                    Type.METHOD -> {
                        type.argumentTypes.forEach(::collect)
                        collect(type.returnType)
                    }
                }
            }
            collect(Type.getType(descriptor))
            return names
        }
    }
}
