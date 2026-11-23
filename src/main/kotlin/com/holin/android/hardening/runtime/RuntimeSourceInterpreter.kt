package com.holin.android.hardening.runtime

import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.AbstractInsnNode
import org.objectweb.asm.tree.LabelNode
import org.objectweb.asm.tree.analysis.SourceInterpreter
import org.objectweb.asm.tree.analysis.SourceValue

/** Keeps resource provenance exact without accumulating unrelated sources across exception edges. */
internal open class RuntimeSourceInterpreter(private val retain: (AbstractInsnNode) -> Boolean) : SourceInterpreter(Opcodes.ASM9) {
    // An unknown source must remain visible: dropping it would turn a mixed known/unknown
    // getIdentifier argument into an apparently proven constant after a control-flow merge.
    private val unknown = LabelNode()
    private val unknownSingle = SourceValue(1, unknown)
    private val unknownDouble = SourceValue(2, unknown)

    private fun project(value: SourceValue?): SourceValue? {
        if (Thread.currentThread().isInterrupted) throw InterruptedException("Runtime bytecode analysis interrupted")
        if (value == null || value.insns.isEmpty() || value.insns.any(retain)) return value
        return if (value.size == 2) unknownDouble else unknownSingle
    }

    override fun newOperation(insn: AbstractInsnNode): SourceValue = requireNotNull(project(super.newOperation(insn)))

    override fun unaryOperation(insn: AbstractInsnNode, value: SourceValue): SourceValue? =
        project(super.unaryOperation(insn, value))

    override fun binaryOperation(insn: AbstractInsnNode, first: SourceValue, second: SourceValue): SourceValue? =
        project(super.binaryOperation(insn, first, second))

    override fun naryOperation(insn: AbstractInsnNode, values: MutableList<out SourceValue>): SourceValue? =
        project(super.naryOperation(insn, values))
}
