package com.holin.android.hardening.junk

import kotlin.random.Random
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Label
import org.objectweb.asm.MethodVisitor
import org.objectweb.asm.Opcodes.*

/** Blocks have one integer input and output. No allocation, exceptions, I/O or unbounded work. */
internal object JunkMethodTemplates {
    private const val VALUE = 0
    private const val COUNTER = 1

    fun write(writer: ClassWriter, method: JunkMethod, random: Random, next: JunkMethod?) {
        val visitor = writer.visitMethod(ACC_PUBLIC or ACC_STATIC, method.name, method.descriptor, null, null)
        with(visitor) {
            visitCode()
            if (method.descriptor.startsWith("(J")) {
                visitVarInsn(LLOAD, 0)
                visitInsn(L2I)
                if (method.descriptor.startsWith("(JI")) {
                    visitVarInsn(ILOAD, 2)
                    visitInsn(IADD)
                }
            } else {
                visitVarInsn(ILOAD, 0)
                if (method.descriptor.startsWith("(II")) {
                    visitVarInsn(ILOAD, 1)
                    visitInsn(IADD)
                }
                if (method.descriptor.startsWith("(III")) {
                    visitVarInsn(ILOAD, 2)
                    visitInsn(IXOR)
                }
            }
            val stages = random.nextInt(2, 5)
            val callAt = random.nextInt(stages + 1)
            repeat(stages) { index ->
                if (callAt == index) next?.emitCall(this)
                block(random)
            }
            if (callAt == stages) next?.emitCall(this)
            if (method.descriptor.endsWith('J')) {
                visitInsn(I2L)
                visitInsn(LRETURN)
            } else {
                visitInsn(IRETURN)
            }
            visitMaxs(0, 0)
            visitEnd()
        }
    }

    private fun MethodVisitor.block(random: Random) {
        when (random.nextInt(8)) {
            0, 1 -> arithmetic(random)
            2 -> choose(random, false)
            3 -> choose(random, true)
            4 -> repeatMix(random, false)
            5 -> repeatMix(random, true)
            6 -> select(random)
            else -> {
                visitInsn(DUP)
                arithmetic(random)
                visitInsn(if (random.nextBoolean()) IADD else IXOR)
            }
        }
    }

    private fun MethodVisitor.choose(random: Random, mask: Boolean) {
        val negative = Label()
        val end = Label()
        visitInsn(DUP)
        if (mask) {
            visitLdcInsn(1 shl random.nextInt(32))
            visitInsn(IAND)
        }
        visitJumpInsn(if (mask) IFEQ else IFLT, negative)
        arithmetic(random)
        visitJumpInsn(GOTO, end)
        visitLabel(negative)
        arithmetic(random)
        visitLabel(end)
    }

    private fun MethodVisitor.repeatMix(random: Random, ascending: Boolean) {
        val loop = Label()
        val rounds = random.nextInt(2, 5)
        visitVarInsn(ISTORE, VALUE)
        visitIntInsn(BIPUSH, if (ascending) 0 else rounds)
        visitVarInsn(ISTORE, COUNTER)
        visitLabel(loop)
        visitVarInsn(ILOAD, VALUE)
        visitVarInsn(ILOAD, COUNTER)
        visitInsn(if (ascending) IXOR else IADD)
        arithmetic(random)
        visitVarInsn(ISTORE, VALUE)
        visitIincInsn(COUNTER, if (ascending) 1 else -1)
        visitVarInsn(ILOAD, COUNTER)
        if (ascending) visitIntInsn(BIPUSH, rounds)
        visitJumpInsn(if (ascending) IF_ICMPLT else IFGT, loop)
        visitVarInsn(ILOAD, VALUE)
    }

    private fun MethodVisitor.select(random: Random) {
        val first = Label()
        val second = Label()
        val fallback = Label()
        val end = Label()
        visitInsn(DUP)
        visitInsn(ICONST_3)
        visitInsn(IAND)
        visitLookupSwitchInsn(fallback, intArrayOf(0, 1), arrayOf(first, second))
        for (arm in listOf(first, second, fallback)) {
            visitLabel(arm)
            arithmetic(random)
            if (arm != fallback) visitJumpInsn(GOTO, end)
        }
        visitLabel(end)
    }

    /** Sixteen distinct arithmetic expressions composed with the seven control-flow forms. */
    private fun MethodVisitor.arithmetic(random: Random) {
        val factor = random.nextInt() or 1
        val shift = random.nextInt(1, 31)
        when (random.nextInt(16)) {
            0 -> binary(IADD, factor)
            1 -> binary(IXOR, factor)
            2 -> binary(IMUL, factor)
            3 -> binary(ISUB, factor)
            4 -> {
                visitInsn(INEG)
                binary(IXOR, factor)
            }
            5 -> {
                binary(IMUL, factor)
                binary(IADD, shift)
            }
            6 -> {
                binary(IXOR, factor)
                binary(IUSHR, shift)
            }
            7 -> {
                binary(IAND, factor)
                binary(ISHL, shift)
            }
            8 -> {
                binary(IOR, factor)
                binary(ISHR, shift)
            }
            9 -> {
                visitInsn(DUP)
                binary(IUSHR, shift)
                visitInsn(IXOR)
            }
            10 -> {
                visitInsn(DUP)
                binary(ISHL, shift)
                visitInsn(IADD)
            }
            11 -> {
                visitInsn(DUP)
                binary(ISHR, shift)
                visitInsn(ISUB)
            }
            12 -> {
                visitInsn(DUP)
                visitInsn(IMUL)
                binary(IXOR, factor)
            }
            13 -> {
                visitInsn(DUP)
                binary(ISUB, 1)
                visitInsn(IAND)
            }
            14 -> {
                visitInsn(DUP)
                visitInsn(INEG)
                visitInsn(IAND)
            }
            else -> {
                visitInsn(DUP)
                binary(ISHL, shift)
                visitInsn(SWAP)
                binary(IUSHR, 32 - shift)
                visitInsn(IOR)
            }
        }
    }

    private fun MethodVisitor.binary(opcode: Int, operand: Int) {
        visitLdcInsn(operand)
        visitInsn(opcode)
    }
}
