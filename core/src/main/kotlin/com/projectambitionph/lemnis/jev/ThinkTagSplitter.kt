package com.projectambitionph.lemnis.jev

/** Shown when a reply was all reasoning and never reached an answer. */
const val UNFINISHED_REASONING =
    "[The model ran out of room while reasoning and didn't reach an answer. Its reasoning is above; " +
        "try a shorter or more specific question.]"

/**
 * Some models write their reasoning inline as `<think>…</think>` text instead of on a separate
 * channel. DeepSeek R1 Distill does it without even the opening tag (its prompt template opens it),
 * so on a phone its replies showed the raw reasoning followed by a literal `</think>`.
 *
 * Fed the streamed text a piece at a time, this turns it into [JevChunk.Thought] and [JevChunk.Text]
 * so reasoning folds away like any other model's. Tags split across pieces are handled by holding
 * back a possible partial tag. [startInThought] is for models whose template opens the tag; any
 * other reply counts as reasoning only when it starts with `<think>`. [open] and [close] name other
 * tags (Gemini's OpenAI-compatible endpoint is asked for thought summaries the same way).
 */
class ThinkTagSplitter(
    startInThought: Boolean = false,
    private val open: String = "<think>",
    private val close: String = "</think>",
) {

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
                        start.startsWith(open) -> {
                            pending.setLength(0)
                            pending.append(start.removePrefix(open))
                            state = State.THOUGHT
                        }
                        // Still could become the opening tag: wait for more.
                        start.isEmpty() || open.startsWith(start) -> return out
                        else -> state = State.TEXT
                    }
                }
                State.THOUGHT -> {
                    val end = pending.indexOf(close)
                    if (end >= 0) {
                        thought(pending.substring(0, end), out)
                        val rest = pending.substring(end + close.length).trimStart()
                        pending.setLength(0)
                        pending.append(rest)
                        closed = true
                        state = State.TEXT
                    } else {
                        val keep = partialTagLength(pending, close)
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
     * never closed it (on a phone, DeepSeek R1 reasoned about "2 plus 2" until the length cap),
     * nothing was answered: a short note says so and points to the reasoning, rather than repeating
     * it as the answer or leaving the reply empty. [noteUnanswered] false leaves that note out, for
     * part of a reply that may rightly hold no answer (a cloud round that only calls tools).
     */
    fun finish(noteUnanswered: Boolean = true): List<JevChunk> {
        val out = mutableListOf<JevChunk>()
        when (state) {
            State.THOUGHT -> thought(pending.toString(), out)
            else -> text(pending.toString(), out)
        }
        pending.setLength(0)
        if (noteUnanswered && !closed && !textEmitted && thoughtSoFar.isNotBlank()) text(UNFINISHED_REASONING, out)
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
