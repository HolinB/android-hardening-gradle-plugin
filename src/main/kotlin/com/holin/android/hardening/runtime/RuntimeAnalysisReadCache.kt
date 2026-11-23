package com.holin.android.hardening.runtime

import org.objectweb.asm.tree.MethodNode
import java.util.IdentityHashMap

/** Bounded, analysis-local reuse for resource-free methods with unchanged summary reads. */
internal class RuntimeAnalysisReadCache(private val methods: Set<MethodNode>) {
    private val observations = IdentityHashMap<MethodNode, Observation>()
    private var current: Observation? = null

    fun unchanged(method: MethodNode): Boolean = observations[method]?.unchanged() == true

    fun begin(method: MethodNode) {
        current = if (method in methods) Observation() else null
    }

    fun finish(method: MethodNode) {
        val completed = current
        if (completed?.valid == true) observations[method] = completed else observations.remove(method)
        current = null
    }

    fun sawResources() { current?.invalidate() }

    fun <K : Any, V> read(map: Map<K, V>, key: K): V? {
        val value = map[key]
        current?.record(map, key, value)
        return value
    }

    fun observeContents(roots: RuntimeContainerOrigins.Snapshot, elements: Map<org.objectweb.asm.tree.AbstractInsnNode, Set<String>>) {
        val observation = current ?: return
        if (!observation.valid) return
        // Include currently empty roots: another method may populate them in a later pass.
        for (root in roots) {
            if (!observation.valid) break
            observation.record(elements, root, elements[root])
        }
    }

    private class Observation {
        private val reads = IdentityHashMap<Map<*, *>, MutableMap<Any, Any?>>()
        private var count = 0
        var valid = true
            private set

        fun record(map: Map<*, *>, key: Any, value: Any?) {
            if (!valid) return
            val entries = reads.getOrPut(map) { hashMapOf() }
            if (entries.containsKey(key)) return
            // Dense obfuscated methods can read tens of thousands of summaries in one
            // pass. A 4K limit invalidated their observation before reuse was possible.
            // At most 32 selected methods retain at most 64K keys each.
            if (++count > 65_536) {
                invalidate()
                return
            }
            // Argument slot maps mutate in place; their sets and all other summaries are immutable.
            entries[key] = if (value is Map<*, *>) value.toMap() else value
        }

        fun unchanged(): Boolean = valid && reads.all { (map, entries) ->
            entries.all { (key, value) -> map[key] == value }
        }

        fun invalidate() {
            valid = false
            reads.clear()
        }
    }
}
