package com.projectambitionph.lemnis.jev

import kotlinx.coroutines.flow.Flow

/**
 * A single request Jev must route to one or more capabilities. [imageBytes] is optional
 * multimodal input attached alongside [text] — a capability that can't use it just ignores it.
 */
data class JevRequest(val text: String, val imageBytes: ByteArray? = null)

/** One unit of a capability's output. Extend this (image, tool-call metadata, ...) as new capability kinds arrive. */
sealed interface JevChunk {
    data class Text(val delta: String) : JevChunk

    /**
     * Reasoning a model wrote before (or between) its answer, when think mode is on. Never part of
     * the answer: consumers that don't show reasoning simply ignore it.
     */
    data class Thought(val delta: String) : JevChunk
}

/**
 * Something Jev can route a request to: a model, a tool bundle, a knowledge source, a device,
 * a remote agent. New capability kinds implement this — Jev itself never needs to know what's
 * behind it.
 */
interface Capability {
    val id: String

    /** Cheap, synchronous check — no model call, no I/O. */
    fun canHandle(request: JevRequest): Boolean

    fun handle(request: JevRequest): Flow<JevChunk>
}

/**
 * The routing abstraction ("Jev"). Lemnis depends only on this
 * interface, never a concrete router, so today's simple implementation can be replaced later —
 * by Jev proper, a local model, or another system — without redesigning the rest of the app.
 *
 * [route] and [combine] are kept as separate steps (not one opaque "handle everything" call) so
 * routing decisions can be tested without invoking any capability, and so a future
 * implementation can fan a request out to more than one capability and merge their results.
 */
interface JevInterface {
    /** Which capabilities should handle this request, in priority order. May be empty. */
    fun route(request: JevRequest): List<Capability>

    /** Merge each routed capability's output into a single response stream. */
    fun combine(request: JevRequest, results: List<Flow<JevChunk>>): Flow<JevChunk>

    /** Convenience: route, invoke each chosen capability, then combine. */
    fun ask(request: JevRequest): Flow<JevChunk> =
        combine(request, route(request).map { it.handle(request) })
}
