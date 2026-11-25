package com.projectambitionph.lemnis.shared.remote

import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/*
 * How the phone reaches a paired PC: which paths to try, given
 * the network the phone is on and what worked there last time, and racing them so the first to
 * answer wins instead of each waiting out the one before. Pure, so it's tested without a network.
 */

/** The network the phone is on now. [key] tells one network from another, for "what worked here". */
data class PhoneNetwork(val kind: Kind, val key: String) {
    enum class Kind {
        /** Wi-Fi or Ethernet: the PC may be on this network. */
        LOCAL,
        /** Mobile data only: home addresses can't be reached from here, so they aren't tried. */
        MOBILE,
        /** No network seen: everything is tried, home first. */
        UNKNOWN,
    }

    companion object {
        val MOBILE = PhoneNetwork(Kind.MOBILE, "mobile")
        val UNKNOWN = PhoneNetwork(Kind.UNKNOWN, "unknown")
    }
}

/** One of the phone's network interfaces, as Java reports it (no Android permission needed). */
data class NetInterface(val name: String, val address: String, val prefixLength: Int)

private val LOCAL_INTERFACE = Regex("^(wlan|eth|swlan|ap|wl)\\d*.*")

/**
 * The phone's network from its up, non-loopback interfaces: a private IPv4 address on a Wi-Fi or
 * Ethernet interface is a local network, keyed by its subnet (e.g. `192.168.1.0/24`, no SSID,
 * which would need location access); any other interface is mobile data.
 */
fun phoneNetwork(interfaces: List<NetInterface>): PhoneNetwork {
    val local = interfaces.firstOrNull { LOCAL_INTERFACE.matches(it.name) && classifyAddress(it.address) == AddressKind.PRIVATE }
    if (local != null) return PhoneNetwork(PhoneNetwork.Kind.LOCAL, "local:" + subnet(local.address, local.prefixLength))
    return if (interfaces.isNotEmpty()) PhoneNetwork.MOBILE else PhoneNetwork.UNKNOWN
}

/** `a.b.c.d/p` for an IPv4 [address] with [prefixLength] bits of network. */
internal fun subnet(address: String, prefixLength: Int): String {
    val ip = runCatching { InetAddress.getByName(address) }.getOrNull() as? Inet4Address ?: return address
    val bits = prefixLength.coerceIn(0, 32)
    val value = ip.address.fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) }
    val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
    val net = value and mask
    return listOf(24, 16, 8, 0).joinToString(".") { ((net shr it) and 0xFF).toString() } + "/$bits"
}

/** A way to reach a paired PC: one of its home addresses, or an away path. */
sealed interface Route {
    data class Home(val address: String, val port: Int) : Route
    data class Away(val candidate: AwayCandidate) : Route
}

/** [route], started [startAfterMs] after the others began, unless one has answered by then. */
data class PlannedRoute(val route: Route, val startAfterMs: Long)

/** After a home address would have timed out: at home the PC answers well before this, and the Internet Server doesn't start. */
const val AWAY_AFTER_HOME_MS = 1_500L

/**
 * When to start each path: the Wi-Fi Server (home addresses) at once, the Internet Server
 * once home has had its chance. On mobile data no home address is tried and the Internet Server
 * starts at once; on a network where it answered last time, it starts with home.
 */
fun planReach(network: PhoneNetwork, home: List<Route.Home>, away: List<AwayCandidate>, lastWon: Route?): List<PlannedRoute> {
    val homeRoutes = if (network.kind == PhoneNetwork.Kind.MOBILE) emptyList() else home.distinct()
    val awayRoutes = away.distinct().map { Route.Away(it) }
    val last = lastWon?.takeIf { it in homeRoutes || it in awayRoutes }
    val awayStart = when {
        network.kind == PhoneNetwork.Kind.MOBILE || homeRoutes.isEmpty() || last is Route.Away -> 0L
        else -> AWAY_AFTER_HOME_MS
    }
    return homeRoutes.map { PlannedRoute(it, 0) } + awayRoutes.map { PlannedRoute(it, awayStart) }
}

/** One path to try: wait [startAfterMs], then [probe]; null means it didn't answer. */
class Attempt<T : Any>(val startAfterMs: Long, val probe: suspend () -> T?)

/**
 * The first non-null answer among [attempts], or null once all have failed. Attempts run in
 * [scope], not as children of the caller: one blocked on a slow connection is left to time out on
 * its own and its answer ignored, rather than holding up the winner. Ones not started yet never are.
 */
suspend fun <T : Any> firstAnswer(scope: CoroutineScope, attempts: List<Attempt<T>>): T? {
    if (attempts.isEmpty()) return null
    val winner = CompletableDeferred<T?>()
    val left = AtomicInteger(attempts.size)
    val jobs = attempts.map { attempt ->
        scope.launch {
            try {
                delay(attempt.startAfterMs)
                if (!winner.isCompleted) runCatching { attempt.probe() }.getOrNull()?.let { winner.complete(it) }
            } finally {
                if (left.decrementAndGet() == 0) winner.complete(null)
            }
        }
    }
    return try {
        winner.await()
    } finally {
        jobs.forEach { it.cancel() }
    }
}
