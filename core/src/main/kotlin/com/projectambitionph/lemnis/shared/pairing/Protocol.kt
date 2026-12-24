package com.projectambitionph.lemnis.shared.pairing

import com.projectambitionph.lemnis.shared.remote.AwayEndpoints
import java.net.InetAddress
import java.net.URLDecoder
import java.net.URLEncoder
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put

/*
 * The wire protocol between paired devices (docs/pairing-protocol.md). Pure functions only, so the
 * rules that keep a paired device to "model inference only" are unit-tested without a network.
 */

const val PROTOCOL_VERSION = 1
const val DEFAULT_GATEWAY_PORT = 47820
const val MDNS_SERVICE_TYPE = "_lemnis._tcp"

const val PATH_STATUS = "/lemnis/v1/status"
const val PATH_PAIR = "/lemnis/v1/pair"
/** The phone's OpenAI-style client appends `/chat/completions` to its base URL. */
const val GATEWAY_BASE_PATH = "/lemnis/v1"
const val PATH_CHAT = "$GATEWAY_BASE_PATH/chat/completions"

/**
 * Resumable replies (§6a): the phone names each chat request `?request=<32 hex>`; after a dropped
 * connection it asks again with the same id and `&from=<lines it already has>`, and the PC streams
 * the rest of the same reply instead of running the model again.
 */
const val QUERY_REQUEST = "request"
const val QUERY_FROM = "from"

/** A fresh request id: 128 random bits as 32 hex characters. */
fun newRequestId(): String {
    val bytes = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
    return bytes.joinToString("") { "%02x".format(it) }
}

/** Whether [id] is a well-formed request id. */
fun isRequestId(id: String?): Boolean = id != null && HEX_32.matches(id)

/**
 * The phone chat a request belongs to, `&chat=<32 hex>`: the PC saves
 * the message and its reply as one desktop chat per phone chat. A key, not the phone's own chat id.
 */
const val QUERY_CHAT = "chat"

/** The chat URL for request [id], resuming after the first [from] lines when [from] > 0, for phone chat [chat]. */
fun chatRequestUrl(origin: String, id: String, from: Int = 0, chat: String? = null): String =
    origin + PATH_CHAT + "?$QUERY_REQUEST=$id" +
        (if (from > 0) "&$QUERY_FROM=$from" else "") +
        (if (chat != null && isRequestId(chat)) "&$QUERY_CHAT=$chat" else "")

/**
 * The key a phone sends for its chat [chatId]: 32 hex characters from this install's random [salt]
 * and the id, so the same chat always gets the same key and two phones' chat 1 never share one.
 */
fun phoneChatKey(salt: String, chatId: Long): String =
    java.security.MessageDigest.getInstance("SHA-256").digest("$salt:$chatId".toByteArray(Charsets.UTF_8))
        .take(16).joinToString("") { "%02x".format(it) }

/** The last user message of a (sanitized) chat request: what the phone asked, for the desktop's history. */
fun lastUserMessage(body: String): String? {
    val messages = runCatching { json.parseToJsonElement(body) as? JsonObject }.getOrNull()?.get("messages") as? JsonArray ?: return null
    val last = messages.lastOrNull { (it as? JsonObject)?.str("role") == "user" } as? JsonObject ?: return null
    return (last["content"] as? JsonPrimitive)?.takeIf { it.isString }?.content
}

/** Query parameters of a request URI's raw query, e.g. `request=…&from=3`. Unknown or repeated keys: first wins. */
fun parseQuery(rawQuery: String?): Map<String, String> =
    rawQuery.orEmpty().split('&').mapNotNull { part ->
        val i = part.indexOf('=')
        if (i <= 0) null else part.substring(0, i) to part.substring(i + 1)
    }.reversed().toMap()

/** Largest chat request a paired device may send (§6). */
const val MAX_CHAT_BODY_BYTES = 256 * 1024
private const val MAX_TOKENS_LIMIT = 4096
private val ALLOWED_ROLES = setOf("system", "user", "assistant")

private val HEX_64 = Regex("[0-9a-f]{64}")
private val HEX_32 = Regex("[0-9a-f]{32}")
private val json = Json { ignoreUnknownKeys = true }

private fun JsonObject.str(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

/**
 * What the desktop's QR code carries: its fingerprint (so the phone's first connection is already
 * pinned), where to reach it, and the one-time code. Addresses are IP literals only, never host
 * names, so scanning a QR can't make the phone look anything up.
 */
data class PairingLink(
    val deviceId: String,
    val fingerprint: String,
    val addresses: List<String>,
    val port: Int,
    val code: String,
    val version: Int = PROTOCOL_VERSION,
) {
    fun toUri(): String = "lemnis-pair:v$version?" + listOf(
        "id" to deviceId,
        "fp" to fingerprint,
        "addr" to addresses.joinToString(","),
        "port" to port.toString(),
        "code" to code,
    ).joinToString("&") { (k, v) -> "$k=" + URLEncoder.encode(v, "UTF-8") }

    companion object {
        /** Null for anything that isn't a well-formed link of a version this build speaks. */
        fun parse(uri: String): PairingLink? {
            val match = Regex("^lemnis-pair:v(\\d+)\\?(.*)$").matchEntire(uri.trim()) ?: return null
            val version = match.groupValues[1].toIntOrNull() ?: return null
            if (version != PROTOCOL_VERSION) return null
            val params = match.groupValues[2].split('&').mapNotNull { part ->
                val i = part.indexOf('=')
                if (i <= 0) null else part.substring(0, i) to URLDecoder.decode(part.substring(i + 1), "UTF-8")
            }.toMap()
            val fp = params["fp"]?.lowercase() ?: return null
            val code = params["code"]?.lowercase() ?: return null
            val port = params["port"]?.toIntOrNull() ?: return null
            val addresses = params["addr"].orEmpty().split(',').map { it.trim() }.filter(::isIpLiteral)
            if (!HEX_64.matches(fp) || !HEX_32.matches(code) || port !in 1..65535 || addresses.isEmpty()) return null
            return PairingLink(params["id"].orEmpty().take(64), fp, addresses, port, code, version)
        }
    }
}

/** An IPv4 or IPv6 literal (no DNS lookup is ever made for it). */
fun isIpLiteral(s: String): Boolean {
    val ipv4 = Regex("^(25[0-5]|2[0-4]\\d|1?\\d?\\d)(\\.(25[0-5]|2[0-4]\\d|1?\\d?\\d)){3}$")
    if (ipv4.matches(s)) return true
    // IPv6: hex groups and colons only, so InetAddress parses it without resolving anything.
    if (s.contains(':') && s.all { it.isLetterOrDigit() || it == ':' || it == '.' } && s.none { it in 'g'..'z' || it in 'G'..'Z' }) {
        return runCatching { InetAddress.getByName(s) }.isSuccess
    }
    return false
}

/** A paired device is a phone unless it says it is one of the user's PCs. */
const val KIND_PHONE = "phone"
const val KIND_PC = "pc"

/** A pairing request (phone, or a PC pairing with a helper), sent over TLS pinned to the QR's fingerprint. */
data class PairRequest(val code: String, val name: String, val kind: String = KIND_PHONE) {
    fun toJson(): String = buildJsonObject { put("code", code); put("name", name); put("kind", kind) }.toString()

    companion object {
        fun parse(body: String): PairRequest? {
            val o = runCatching { json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return null
            val code = o.str("code")?.lowercase()?.takeIf { HEX_32.matches(it) } ?: return null
            // Anything but a known kind is a phone: the kind that grants less.
            return PairRequest(code, cleanDeviceName(o.str("name")), if (o.str("kind") == KIND_PC) KIND_PC else KIND_PHONE)
        }
    }
}

data class PairResponse(val approved: Boolean, val name: String) {
    fun toJson(): String = buildJsonObject { put("approved", approved); put("name", name) }.toString()

    companion object {
        fun parse(body: String): PairResponse? {
            val o = runCatching { json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return null
            return PairResponse((o["approved"] as? JsonPrimitive)?.booleanOrNull ?: return null, cleanDeviceName(o.str("name")))
        }
    }
}

/**
 * What a paired device may learn about the desktop (§6): no more than this. [away] is where to
 * reach it away from home, sent only to a phone whose away switch is on. [ram] and [models]
 * are for the phone's Server page: totals and file names with sizes, never paths.
 */
data class GatewayStatus(
    val version: Int,
    val name: String,
    val model: String?,
    val modelBytes: Long?,
    val busy: Boolean,
    val away: AwayEndpoints? = null,
    /** The PC keeps replies for resuming (§6a). An older PC leaves it out, and the phone then never resumes. */
    val resume: Boolean = false,
    /** The loaded model's context in tokens, so the phone sends as much history as fits. Null from an older PC. */
    val contextTokens: Int? = null,
    /** Whether the loaded model's template lets a request switch thinking off and on. */
    val canThink: Boolean = false,
    /** The PC's RAM in use and in all, for the phone's Server page. Null from an older PC. */
    val ram: PcRam? = null,
    /** The model files on the PC (name and size only), for the phone's Server page. Empty from an older PC. */
    val models: List<PcModel> = emptyList(),
) {
    fun toJson(): String = buildJsonObject {
        put("v", version)
        put("name", name)
        model?.let { put("model", it) }
        modelBytes?.let { put("modelBytes", it) }
        put("busy", busy)
        away?.let { put("away", it.toJson()) }
        if (resume) put("resume", true)
        contextTokens?.let { put("contextTokens", it) }
        if (canThink) put("canThink", true)
        ram?.let { put("ram", buildJsonObject { put("used", it.usedBytes); put("total", it.totalBytes) }) }
        if (models.isNotEmpty()) put("models", buildJsonArray {
            models.take(MAX_STATUS_MODELS).forEach { m -> add(buildJsonObject { put("name", m.name); put("bytes", m.bytes) }) }
        })
    }.toString()

    companion object {
        fun parse(body: String): GatewayStatus? {
            val o = runCatching { json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return null
            return GatewayStatus(
                version = (o["v"] as? JsonPrimitive)?.intOrNull ?: return null,
                name = cleanDeviceName(o.str("name")),
                model = o.str("model"),
                modelBytes = (o["modelBytes"] as? JsonPrimitive)?.longOrNull,
                busy = (o["busy"] as? JsonPrimitive)?.booleanOrNull ?: false,
                away = (o["away"] as? JsonObject)?.let(AwayEndpoints::from),
                resume = (o["resume"] as? JsonPrimitive)?.booleanOrNull ?: false,
                // Bounded, so a broken status can't make the phone send far too much or nothing.
                contextTokens = (o["contextTokens"] as? JsonPrimitive)?.intOrNull?.takeIf { it in 2048..1_048_576 },
                canThink = (o["canThink"] as? JsonPrimitive)?.booleanOrNull ?: false,
                ram = (o["ram"] as? JsonObject)?.let { r ->
                    val used = (r["used"] as? JsonPrimitive)?.longOrNull?.takeIf { it >= 0 }
                    val total = (r["total"] as? JsonPrimitive)?.longOrNull?.takeIf { it > 0 }
                    if (used != null && total != null) PcRam(used.coerceAtMost(total), total) else null
                },
                models = (o["models"] as? JsonArray).orEmpty().take(MAX_STATUS_MODELS).mapNotNull { e ->
                    val m = e as? JsonObject ?: return@mapNotNull null
                    val name = m.str("name")?.filter { !it.isISOControl() }?.trim()?.take(120)?.takeIf { it.isNotEmpty() } ?: return@mapNotNull null
                    val bytes = (m["bytes"] as? JsonPrimitive)?.longOrNull?.takeIf { it >= 0 } ?: return@mapNotNull null
                    PcModel(name, bytes)
                },
            )
        }
    }
}

/** The PC's RAM in use and in all, as the phone's Server page shows it. */
data class PcRam(val usedBytes: Long, val totalBytes: Long)

/** A model file on the PC: its name and size, nothing else. */
data class PcModel(val name: String, val bytes: Long)

/** The most model files a status lists. */
const val MAX_STATUS_MODELS = 64

/** A device name for display: one line, printable, bounded. */
fun cleanDeviceName(name: String?): String =
    name.orEmpty().filter { !it.isISOControl() }.trim().take(60).ifEmpty { "unnamed device" }

/**
 * The only chat request a paired device may make (§6, D2/D4), rebuilt from scratch: text
 * messages with known roles, optional temperature and max_tokens, the Think switch
 * (`chat_template_kwargs.enable_thinking`, a boolean only), always streamed. Anything else (tools,
 * images, other template variables or parameters) is dropped. Null when the request isn't usable.
 */
fun sanitizeChatBody(raw: String): String? {
    if (raw.toByteArray(Charsets.UTF_8).size > MAX_CHAT_BODY_BYTES) return null
    val o = runCatching { json.parseToJsonElement(raw) as? JsonObject }.getOrNull() ?: return null
    val messages = (o["messages"] as? JsonArray)?.map { element ->
        val m = element as? JsonObject ?: return null
        val role = m.str("role")?.takeIf { it in ALLOWED_ROLES } ?: return null
        val content = (m["content"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return null
        role to content
    } ?: return null
    if (messages.isEmpty()) return null
    return buildJsonObject {
        put("model", "local")
        put("stream", true)
        put("messages", buildJsonArray {
            messages.forEach { (role, content) -> add(buildJsonObject { put("role", role); put("content", content) }) }
        })
        (o["temperature"] as? JsonPrimitive)?.doubleOrNull?.takeIf { it in 0.0..2.0 }?.let { put("temperature", it) }
        (o["max_tokens"] as? JsonPrimitive)?.intOrNull?.let { put("max_tokens", it.coerceIn(1, MAX_TOKENS_LIMIT)) }
        thinkingOf(o)?.let { on -> put("chat_template_kwargs", buildJsonObject { put("enable_thinking", on) }) }
    }.toString()
}

/** The request's Think switch: `chat_template_kwargs.enable_thinking` as a JSON boolean, else null. */
private fun thinkingOf(request: JsonObject): Boolean? {
    val value = (request["chat_template_kwargs"] as? JsonObject)?.get("enable_thinking") as? JsonPrimitive ?: return null
    return if (value.isString) null else value.booleanOrNull
}

/**
 * Auto routing (§9): the paired PC answers when it's reachable, idle, and its model is bigger
 * than the phone's; otherwise the phone does. Sizes stand in for capability: a bigger file is a
 * bigger model at similar quantisation.
 */
fun preferRemote(remote: GatewayStatus?, localModelBytes: Long?): Boolean {
    if (remote == null || remote.busy || remote.version != PROTOCOL_VERSION) return false
    val remoteBytes = remote.modelBytes ?: return false
    return localModelBytes == null || remoteBytes > localModelBytes
}
