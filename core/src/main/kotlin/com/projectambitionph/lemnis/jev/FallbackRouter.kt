package com.projectambitionph.lemnis.jev

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.flow.flow

/**
 * Tries capabilities in the user's order and moves to the next one when an answer fails before
 * any of it was shown (no key credit left, rate limit, offline, a refusal). Once a capability has
 * written part of its answer, a failure is reported instead of switching mid-reply.
 *
 * [order] is re-read per request, so a key added or removed in settings applies at once. A
 * capability's [Capability.canHandle] doubles as "is it ready", so routing stays pure and testable.
 * [onAnswer] says which capability is answering, so the UI can show it.
 */
class FallbackRouter(
    private val order: () -> List<Capability>,
    private val onAnswer: (Capability) -> Unit = {},
) : JevInterface {

    override fun route(request: JevRequest): List<Capability> = order().filter { it.canHandle(request) }

    /** The results are tried in order; the first that completes is the answer. */
    override fun combine(request: JevRequest, results: List<Flow<JevChunk>>): Flow<JevChunk> =
        if (results.isEmpty()) emptyFlow() else tryInOrder(results.map { flow -> { flow } }, onStart = {})

    /** Like [combine], but only starts a capability when the ones before it have failed. */
    override fun ask(request: JevRequest): Flow<JevChunk> {
        val routed = route(request)
        return tryInOrder(routed.map { capability -> { capability.handle(request) } }, onStart = { i -> onAnswer(routed[i]) })
    }

    private fun tryInOrder(attempts: List<() -> Flow<JevChunk>>, onStart: (Int) -> Unit): Flow<JevChunk> = flow {
        attempts.forEachIndexed { index, attempt ->
            var shownText = false
            try {
                onStart(index)
                attempt().collect { chunk ->
                    if (chunk is JevChunk.Text) shownText = true
                    emit(chunk)
                }
                return@flow
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (shownText || index == attempts.lastIndex) throw e
            }
        }
    }
}
