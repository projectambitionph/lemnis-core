package com.projectambitionph.lemnis.jev

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** A capability that answers with its id, or fails after writing [writeBeforeFailing] (if [fails]). */
private class Brain(
    override val id: String,
    var ready: Boolean = true,
    var fails: Boolean = false,
    var writeBeforeFailing: String? = null,
) : Capability {
    var started = 0
    override fun canHandle(request: JevRequest) = ready
    override fun handle(request: JevRequest): Flow<JevChunk> = flow {
        started++
        writeBeforeFailing?.let { emit(JevChunk.Text(it)) }
        if (fails) error("$id failed")
        emit(JevChunk.Text(id))
    }
}

class FallbackRouterTest {
    private val request = JevRequest("hi")
    private val claude = Brain("claude")
    private val gemini = Brain("gemini")
    private val local = Brain("local")
    private val answered = mutableListOf<String>()
    private val router = FallbackRouter({ listOf(claude, gemini, local) }) { answered += it.id }

    private fun text(flow: Flow<JevChunk>) = runBlocking { flow.toList().filterIsInstance<JevChunk.Text>().joinToString("") { it.delta } }

    @Test
    fun firstReadyBrainAnswersAndTheRestNeverStart() {
        assertEquals("claude", text(router.ask(request)))
        assertEquals(listOf("claude"), answered)
        assertEquals(0, gemini.started)
    }

    @Test
    fun brainsWithoutAKeyOrModelAreSkipped() {
        claude.ready = false
        assertEquals(listOf(gemini, local), router.route(request))
        assertEquals("gemini", text(router.ask(request)))
    }

    @Test
    fun aFailureBeforeAnyTextMovesToTheNextBrain() {
        claude.fails = true
        assertEquals("gemini", text(router.ask(request)))
        assertEquals(listOf("claude", "gemini"), answered)
    }

    @Test
    fun aFailureMidAnswerIsReportedNotSwitched() {
        claude.fails = true
        claude.writeBeforeFailing = "half an ans"
        try {
            text(router.ask(request))
            fail("expected the failure to surface")
        } catch (e: IllegalStateException) {
            assertEquals("claude failed", e.message)
        }
        assertEquals(0, gemini.started)
    }

    @Test
    fun whenEveryBrainFailsTheLastErrorSurfaces() {
        listOf(claude, gemini, local).forEach { it.fails = true }
        try {
            text(router.ask(request))
            fail("expected a failure")
        } catch (e: IllegalStateException) {
            assertEquals("local failed", e.message)
        }
    }

    @Test
    fun nothingReadyMeansAnEmptyRoute() {
        listOf(claude, gemini, local).forEach { it.ready = false }
        assertTrue(router.route(request).isEmpty())
        assertEquals("", text(router.ask(request)))
    }
}
