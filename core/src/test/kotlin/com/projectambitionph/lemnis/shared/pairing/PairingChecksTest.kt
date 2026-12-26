package com.projectambitionph.lemnis.shared.pairing

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The pairing side's small yes/no checks: which strings are address literals. */
class PairingChecksTest {

    @Test
    fun ipv4LiteralsAreRecognised() {
        assertTrue(isIpLiteral("192.168.1.20"))
        assertTrue(isIpLiteral("10.0.0.1"))
        assertTrue(isIpLiteral("255.255.255.255"))
        assertFalse(isIpLiteral("256.1.1.1"))
        assertFalse(isIpLiteral("192.168.1"))
        assertFalse(isIpLiteral("192.168.1.1.1"))
        assertFalse(isIpLiteral(""))
    }

    @Test
    fun hostNamesAreNeverIpLiterals() {
        assertFalse(isIpLiteral("localhost"))
        assertFalse(isIpLiteral("my-pc.local"))
        assertFalse(isIpLiteral("example.com:8443"))
    }

    @Test
    fun ipv6LiteralsAreRecognised() {
        assertTrue(isIpLiteral("::1"))
        assertTrue(isIpLiteral("fe80::1"))
        assertTrue(isIpLiteral("2001:db8::8a2e:370:7334"))
        assertFalse(isIpLiteral("fe80::1%wlan0"))
        assertFalse(isIpLiteral("zz::1"))
    }
}
