package com.projectambitionph.lemnis.jev

private const val OPEN = "<think>"
private const val CLOSE = "</think>"

/**
 * Some models write their reasoning inline as `<think>…</think>` text instead of on a separate
 * channel. DeepSeek R1 Distill does it without even the opening tag (its prompt template opens it),
 * so on a phone its replies showed the raw reasoning followed by a literal `</think>`.
 *
 * Fed the streamed text a piece at a time, this turns it into [JevChunk.Thought] and [JevChunk.Text]
 * so reasoning folds away like any other model's. Tags split across pieces are handled by holding
 * back a possible partial tag. [startInThought] is for models whose template opens the tag; any
 * other reply counts as reasoning only when it starts with `<think>`.
 */
class ThinkTagSplitter(startInThought: Boolean = false) {

    private enum class State { DECIDING, THOUGHT, TEXT }

    private var state = if (startInThought) State.THOUGHT else State.DECIDING
    private val pending = StringBuilder()
    private val thoughtSoFar = StringBuilder()
    private var closed = false
    private var textEmitted = false

    fun feed(delta: String): List<JevChunk> {
        pending.append(delta)
        val out = mutableListOf<JevChunk>()
        while (true) {
            when (state) {
                State.DECIDING -> {
                    val start = pending.toString().trimStart()
                    when {
                        start.startsWith(OPEN) -> {
                            pending.setLength(0)
                            pending.append(start.removePrefix(OPEN))
                            state = State.THOUGHT
                        }
                        // Still could become "<think>": wait for more.
                        start.isEmpty() || OPEN.startsWith(start) -> return out
                        else -> state = State.TEXT
                    }
                }
                State.THOUGHT -> {
                    val end = pending.indexOf(CLOSE)
                    if (end >= 0) {
                        thought(pending.substring(0, end), out)
                        val rest = pending.substring(end + CLOSE.length).trimStart()
                        pending.setLength(0)
                        pending.append(rest)
                        closed = true
                        state = State.TEXT
                    } else {
                        val keep = partialTagLength(pending, CLOSE)
                        thought(pending.substring(0, pending.length - keep), out)
                        pending.delete(0, pending.length - keep)
                        return out
                    }
                }
                State.TEXT -> {
                    text(pending.toString(), out)
                    pending.setLength(0)
                    return out
                }
            }
        }
    }

    /**
     * End of the reply. Whatever is held back is flushed. If the reply was treated as reasoning but
     * never closed it, nothing visible was answered, so the reasoning is shown as the answer rather
     * than leaving an empty reply.
     */
    fun finish(): List<JevChunk> {
        val out = mutableListOf<JevChunk>()
        when (state) {
            State.THOUGHT -> thought(pending.toString(), out)
            else -> text(pending.toString(), out)
        }
        pending.setLength(0)
        if (!closed && !textEmitted && thoughtSoFar.isNotBlank()) text(thoughtSoFar.toString().trim(), out)
        return out
    }

    private fun thought(s: String, out: MutableList<JevChunk>) {
        if (s.isEmpty()) return
        thoughtSoFar.append(s)
        out += JevChunk.Thought(s)
    }

    private fun text(s: String, out: MutableList<JevChunk>) {
        if (s.isEmpty()) return
        textEmitted = true
        out += JevChunk.Text(s)
    }

    /** How many trailing characters of [s] could be the start of [tag]. */
    private fun partialTagLength(s: CharSequence, tag: String): Int {
        for (n in minOf(tag.length - 1, s.length) downTo 1) {
            if (s.subSequence(s.length - n, s.length).toString() == tag.substring(0, n)) return n
        }
        return 0
    }
}
