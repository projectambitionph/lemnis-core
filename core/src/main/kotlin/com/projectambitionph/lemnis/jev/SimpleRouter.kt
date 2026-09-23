package com.projectambitionph.lemnis.jev

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow

/**
 * Today's router: picks the first registered capability that accepts the request. With one
 * capability (the local model) this is a formality, not real intelligence — that's intentional.
 * The initial implementation is meant to be simple; this is it, kept behind
 * [JevInterface] so it can be swapped for something smarter without touching callers.
 */
class SimpleRouter(private val capabilities: List<Capability>) : JevInterface {

    override fun route(request: JevRequest): List<Capability> {
        val handler = capabilities.firstOrNull { it.canHandle(request) } ?: return emptyList()
        return listOf(handler)
    }

    override fun combine(request: JevRequest, results: List<Flow<JevChunk>>): Flow<JevChunk> =
        results.firstOrNull() ?: emptyFlow()
}
