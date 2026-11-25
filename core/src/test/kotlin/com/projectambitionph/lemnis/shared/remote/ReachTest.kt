package com.projectambitionph.lemnis.shared.remote

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ReachTest {

    private val home = listOf(Route.Home("192.168.1.20", 47820), Route.Home("192.168.1.21", 47820))
    private val relay = AwayCandidate.Relay(RelayLink("198.51.100.2", 443, "a".repeat(64)), "b".repeat(64))
    private val away = listOf(relay)
    private val wifi = PhoneNetwork(PhoneNetwork.Kind.LOCAL, "local:192.168.1.0/24")

    private fun starts(plan: List<PlannedRoute>) = plan.associate { it.route to it.startAfterMs }

    // --- which network ---

    @Test
    fun wifiWithAPrivateAddressIsLocalKeyedBySubnet() {
        val n = phoneNetwork(listOf(NetInterface("rmnet_data0", "10.45.3.9", 30), NetInterface("wlan0", "192.168.1.57", 24)))
        assertEquals(PhoneNetwork(PhoneNetwork.Kind.LOCAL, "local:192.168.1.0/24"), n)
    }

    @Test
    fun mobileDataAloneIsMobileEvenWithAPrivateLookingAddress() {
        assertEquals(PhoneNetwork.MOBILE, phoneNetwork(listOf(NetInterface("rmnet_data0", "10.45.3.9", 30))))
        assertEquals(PhoneNetwork.MOBILE, phoneNetwork(listOf(NetInterface("tun0", "10.8.0.2", 24))))
        assertEquals(PhoneNetwork.UNKNOWN, phoneNetwork(emptyList()))
    }

    @Test
    fun subnetsMaskTheHostBits() {
        assertEquals("10.0.0.0/8", subnet("10.20.30.40", 8))
        assertEquals("172.16.4.128/25", subnet("172.16.4.200", 25))
    }

    // --- the plan ---

    @Test
    fun onWifiHomeGoesFirstAndTheInternetServerOnlyAfterHomeHadItsChance() {
        val s = starts(planReach(wifi, home, away, lastWon = null))
        assertEquals(0L, s[home[0]])
        assertEquals(0L, s[home[1]])
        assertEquals(AWAY_AFTER_HOME_MS, s[Route.Away(relay)])
    }

    @Test
    fun onMobileDataHomeIsSkippedAndTheInternetServerStartsAtOnce() {
        val plan = planReach(PhoneNetwork.MOBILE, home, away, lastWon = null)
        assertTrue(plan.none { it.route is Route.Home })
        assertEquals(0L, starts(plan)[Route.Away(relay)])
    }

    @Test
    fun onAWifiWhereTheInternetServerWorkedItStartsWithHome() {
        val cafe = PhoneNetwork(PhoneNetwork.Kind.LOCAL, "local:10.0.0.0/24")
        val s = starts(planReach(cafe, home, away, lastWon = Route.Away(relay)))
        assertEquals(0L, s[Route.Away(relay)])
        assertEquals(0L, s[home[0]])
    }

    @Test
    fun aLastWinnerThatNoLongerExistsIsIgnored() {
        val gone = Route.Away(AwayCandidate.Relay(RelayLink("198.51.100.9", 443, "c".repeat(64)), "d".repeat(64)))
        assertEquals(starts(planReach(wifi, home, away, null)), starts(planReach(wifi, home, away, gone)))
    }

    @Test
    fun withNoHomeAddressesTheInternetServerStartsAtOnce() {
        assertEquals(0L, starts(planReach(wifi, emptyList(), away, null))[Route.Away(relay)])
    }
    // --- the race ---

    @Test
    fun theFirstToAnswerWinsAndLaterOnesNeverStart() = runTest {
        val started = mutableListOf<String>()
        fun attempt(name: String, start: Long, takes: Long, answers: Boolean) = Attempt(start) {
            started += name
            delay(takes)
            name.takeIf { answers }
        }
        val won = firstAnswer(this, listOf(
            attempt("home", 0, 1_500, answers = false),   // times out
            attempt("ipv6", 0, 4_000, answers = false),   // times out
            attempt("mapped", 300, 200, answers = true),
            attempt("relay", 1_300, 100, answers = true),
        ))
        assertEquals("mapped", won)
        assertEquals(500L, currentTime) // not 1.5 s + 4 s + … as one after another
        assertTrue("relay" !in started)
    }

    @Test
    fun nullOnlyOnceEveryPathHasFailed() = runTest {
        val won = firstAnswer(this, listOf(Attempt<String>(0) { delay(1_500); null }, Attempt(0) { error("refused") }))
        assertNull(won)
        assertEquals(1_500L, currentTime)
    }
}
