package com.projectambitionph.lemnis.jev

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow

/** Which engine the user wants answering: the on-device model, a cloud API, or whichever is available. */
enum class RouteMode { LOCAL, CLOUD, AUTO }

/**
 * Routes between one local and one (optional) cloud capability by the user's [RouteMode]. A
 * capability's [Capability.canHandle] doubles as "is it ready" (model loaded, key configured), so
 * this stays a pure decision — no model, no network — and is unit-tested with fakes.
 *
 * AUTO prefers local: Lemnis is local-first, and the cloud only answers when the phone can't.
 */
class PreferenceRouter(
    private val local: Capability,
    private val cloud: Capability?,
    private val mode: () -> RouteMode,
) : JevInterface {

    override fun route(request: JevRequest): List<Capability> {
        val localOk = local.canHandle(request)
        val cloudOk = cloud?.canHandle(request) == true
        val chosen = when (mode()) {
            RouteMode.LOCAL -> local.takeIf { localOk }
            RouteMode.CLOUD -> cloud.takeIf { cloudOk }
            RouteMode.AUTO -> if (localOk) local else cloud.takeIf { cloudOk }
        }
        return listOfNotNull(chosen)
    }

    override fun combine(request: JevRequest, results: List<Flow<JevChunk>>): Flow<JevChunk> =
        results.firstOrNull() ?: emptyFlow()
}

/**
 * Screen captures are private by nature, so AUTO never quietly sends one to the cloud: when the
 * local model can't answer and the cloud would, the user is asked first. Explicit CLOUD mode is
 * the user's standing choice (the panel shows it), so it doesn't ask again.
 */
fun needsCloudConfirmation(mode: RouteMode, localReady: Boolean, cloudReady: Boolean, hasCapture: Boolean): Boolean =
    hasCapture && mode == RouteMode.AUTO && !localReady && cloudReady

/** What the panel says when [PreferenceRouter.route] comes back empty; null when something can answer. */
fun unavailableReason(mode: RouteMode, localReady: Boolean, cloudReady: Boolean): String? = when (mode) {
    RouteMode.LOCAL -> if (localReady) null else "The local model isn't loaded. Load it, or switch to Cloud."
    RouteMode.CLOUD -> if (cloudReady) null else "Cloud AI isn't set up. Add a Gemini API key in Lemnis Settings."
    RouteMode.AUTO -> if (localReady || cloudReady) null
        else "Nothing can answer yet: load the local model, or add a Gemini API key in Lemnis Settings."
}
