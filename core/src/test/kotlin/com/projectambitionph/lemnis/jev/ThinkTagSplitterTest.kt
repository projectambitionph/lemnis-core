package com.projectambitionph.lemnis.jev

import org.junit.Assert.assertEquals
import org.junit.Test

class ThinkTagSplitterTest {

    private fun run(splitter: ThinkTagSplitter, vararg pieces: String): Pair<String, String> {
        val chunks = pieces.flatMap { splitter.feed(it) } + splitter.finish()
        val thought = chunks.filterIsInstance<JevChunk.Thought>().joinToString("") { it.delta }
        val text = chunks.filterIsInstance<JevChunk.Text>().joinToString("") { it.delta }
        return thought to text
    }

    @Test
    fun deepSeekStyleReasoningWithoutAnOpeningTagFoldsAway() {
        val (thought, text) = run(ThinkTagSplitter(startInThought = true), "Let me add 2 and 2.", " That is 4.\n</think>\n\n", "The answer is 4.")
        assertEquals("Let me add 2 and 2. That is 4.\n", thought)
        assertEquals("The answer is 4.", text)
    }

    @Test
    fun aClosingTagSplitAcrossPiecesIsStillFound() {
        val (thought, text) = run(ThinkTagSplitter(startInThought = true), "hmm</th", "ink>ok")
        assertEquals("hmm", thought)
        assertEquals("ok", text)
    }

    @Test
    fun anOpeningTagAtTheStartIsRecognisedEvenWhenSplit() {
        val (thought, text) = run(ThinkTagSplitter(), "  <thi", "nk>plan</think>answer")
        assertEquals("plan", thought)
        assertEquals("answer", text)
    }

    @Test
    fun ordinaryRepliesPassThroughUntouched() {
        val (thought, text) = run(ThinkTagSplitter(), "Hello", " <think> is just a word here")
        assertEquals("", thought)
        assertEquals("Hello <think> is just a word here", text)
    }

    @Test
    fun reasoningThatNeverClosesIsShownAsTheAnswer() {
        val (thought, text) = run(ThinkTagSplitter(startInThought = true), "only reasoning, cut off")
        assertEquals("only reasoning, cut off", thought)
        assertEquals("only reasoning, cut off", text)
    }
}
