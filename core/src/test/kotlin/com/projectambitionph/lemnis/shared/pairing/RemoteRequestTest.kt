package com.projectambitionph.lemnis.shared.pairing

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** The parts of a chat request the phone and the PC must agree on. */
class RemoteRequestTest {

    @Test
    fun theChatKeyIsStableAndGoesInTheUrlOnlyWhenWellFormed() {
        val key = phoneChatKey("salt", 7)
        assertTrue(isRequestId(key))
        assertEquals(key, phoneChatKey("salt", 7))
        assertNotEquals(key, phoneChatKey("salt", 8))
        assertNotEquals(key, phoneChatKey("other phone", 7))
        assertTrue(chatRequestUrl("https://pc:1", "r", 0, key).endsWith("&$QUERY_CHAT=$key"))
        assertFalse(chatRequestUrl("https://pc:1", "r", 0, "../x").contains("&$QUERY_CHAT="))
        assertFalse(chatRequestUrl("https://pc:1", "r").contains("&$QUERY_CHAT="))
    }

    @Test
    fun theLastUserMessageIsWhatThePhoneAsked() {
        val body = """{"messages":[{"role":"user","content":"earlier"},{"role":"assistant","content":"ok"},{"role":"user","content":"hi"}]}"""
        assertEquals("hi", lastUserMessage(sanitizeChatBody(body)!!))
        assertNull(lastUserMessage("not json"))
    }

    @Test
    fun statusCarriesTheResumeFlag() {
        val status = GatewayStatus(PROTOCOL_VERSION, "pc", null, null, false, resume = true)
        assertTrue(GatewayStatus.parse(status.toJson())!!.resume)
        assertFalse(GatewayStatus.parse(status.copy(resume = false).toJson())!!.resume)
    }
}
