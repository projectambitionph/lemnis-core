package com.projectambitionph.lemnis.shared.remote

import com.projectambitionph.lemnis.shared.pairing.PATH_CHAT
import com.projectambitionph.lemnis.shared.pairing.PATH_STATUS
import com.projectambitionph.lemnis.shared.pairing.isIpLiteral
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/*
 * Remote access. Pure rules only: what a phone may reach from
 * outside the home network, where a PC can be found away from home, and in what order to try.
 */

/** A phone says whether it has a screen lock on every status call: away access needs one. */
const val HEADER_SCREEN_LOCK = "X-Lemnis-Screen-Lock"

/**
 * The only calls the Internet Server door serves: status and chat. Pairing
 * is never reachable from outside the home network, whoever asks.
 */
fun remoteAllowed(path: String, method: String): Boolean = when (path) {
    PATH_STATUS -> method == "GET"
    PATH_CHAT -> method == "POST"
    else -> false
}

/** How the phone reached the PC: the chat header names it. */
enum class PcPath(val label: String) {
    LAN("Wi-Fi Server"),
    RELAY("Internet Server"),
}

/**
 * Where a PC can be reached away from home: its Internet Server ([relay], a relay link) and
 * the PC's rendezvous [relayId] there, as the PC tells each phone set to the Internet Server.
 */
data class AwayEndpoints(
    val relay: String,
    val relayId: String,
    val at: Long = 0,
) {
    fun toJson(): JsonObject = buildJsonObject {
        put("relay", relay)
        put("relayId", relayId)
        put("at", at)
    }

    /** The same, as text: what the phone stores. */
    fun toJsonString(): String = toJson().toString()

    companion object {
        private val json = Json { ignoreUnknownKeys = true }
        private val HEX_64 = Regex("[0-9a-f]{64}")

        fun parse(text: String): AwayEndpoints? = runCatching { json.parseToJsonElement(text) as? JsonObject }.getOrNull()?.let(::from)

        /** Only a well-formed relay link with a well-formed id; anything else is nothing to try. */
        fun from(o: JsonObject): AwayEndpoints? {
            val relayId = (o["relayId"] as? JsonPrimitive)?.contentOrNull?.lowercase()?.takeIf { HEX_64.matches(it) } ?: return null
            val relay = (o["relay"] as? JsonPrimitive)?.contentOrNull?.takeIf { RelayLink.parse(it) != null } ?: return null
            return AwayEndpoints(relay, relayId, (o["at"] as? JsonPrimitive)?.longOrNull ?: 0)
        }
    }
}

/** The way to reach a PC away from home: its Internet Server. */
sealed interface AwayCandidate {
    data class Relay(val link: RelayLink, val relayId: String) : AwayCandidate
}

/** What to try away from home: the Internet Server, when the PC has told this phone of one. */
fun awayCandidates(away: AwayEndpoints?): List<AwayCandidate> =
    listOfNotNull(away?.let { a -> RelayLink.parse(a.relay)?.let { AwayCandidate.Relay(it, a.relayId) } })

/** What kind of address an interface has (the phone's network, [phoneNetwork]). */
enum class AddressKind { GLOBAL, PRIVATE, CGNAT, OTHER }

/** RFC 1918 private, RFC 6598 shared (CGNAT, 100.64.0.0/10), or global. */
fun classifyAddress(ip: String): AddressKind {
    if (!isIpLiteral(ip)) return AddressKind.OTHER
    val a = runCatching { InetAddress.getByName(ip) }.getOrNull() ?: return AddressKind.OTHER
    if (a.isAnyLocalAddress || a.isLoopbackAddress || a.isLinkLocalAddress || a.isMulticastAddress) return AddressKind.OTHER
    return when (a) {
        is Inet4Address -> {
            val b = a.address.map { it.toInt() and 0xFF }
            when {
                b[0] == 100 && b[1] in 64..127 -> AddressKind.CGNAT
                a.isSiteLocalAddress -> AddressKind.PRIVATE
                b[0] == 0 || b[0] >= 224 -> AddressKind.OTHER
                else -> AddressKind.GLOBAL
            }
        }
        is Inet6Address -> {
            val first = a.address[0].toInt() and 0xFF
            when {
                first and 0xFE == 0xFC -> AddressKind.PRIVATE // fc00::/7, unique local
                first and 0xE0 == 0x20 -> AddressKind.GLOBAL // 2000::/3
                else -> AddressKind.OTHER
            }
        }
        else -> AddressKind.OTHER
    }
}

