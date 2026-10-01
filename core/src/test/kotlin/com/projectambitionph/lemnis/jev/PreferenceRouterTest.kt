package com.projectambitionph.lemnis.jev

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private class Fake(override val id: String, var ready: Boolean) : Capability {
    override fun canHandle(request: JevRequest) = ready
    override fun handle(request: JevRequest): Flow<JevChunk> = flowOf(JevChunk.Text(id))
}

class PreferenceRouterTest {
    private val request = JevRequest("hi")
    private val local = Fake("local", ready = true)
    private val cloud = Fake("cloud", ready = true)
    private var mode = RouteMode.AUTO
    private val router = PreferenceRouter(local, cloud) { mode }

    @Test
    fun autoPrefersLocalWhenBothReady() {
        assertEquals(listOf(local), router.route(request))
    }

    @Test
    fun autoFallsBackToCloudWhenLocalNotReady() {
        local.ready = false
        assertEquals(listOf(cloud), router.route(request))
    }

    @Test
    fun localModeNeverUsesCloud() {
        mode = RouteMode.LOCAL
        local.ready = false
        assertTrue(router.route(request).isEmpty())
    }

    @Test
    fun cloudModeUsesCloudEvenWhenLocalReady() {
        mode = RouteMode.CLOUD
        assertEquals(listOf(cloud), router.route(request))
    }

    @Test
    fun cloudModeWithoutCloudConfiguredIsEmpty() {
        mode = RouteMode.CLOUD
        assertTrue(PreferenceRouter(local, null) { mode }.route(request).isEmpty())
    }

    @Test
    fun nothingReadyIsEmpty() {
        local.ready = false
        cloud.ready = false
        assertTrue(router.route(request).isEmpty())
    }

    @Test
    fun autoAsksBeforeSendingACaptureToCloud() {
        assertTrue(needsCloudConfirmation(RouteMode.AUTO, localReady = false, cloudReady = true, hasCapture = true))
    }

    @Test
    fun noConfirmationForTypedTextOrExplicitCloudOrLocalAnswering() {
        assertFalse(needsCloudConfirmation(RouteMode.AUTO, localReady = false, cloudReady = true, hasCapture = false))
        assertFalse(needsCloudConfirmation(RouteMode.CLOUD, localReady = false, cloudReady = true, hasCapture = true))
        assertFalse(needsCloudConfirmation(RouteMode.AUTO, localReady = true, cloudReady = true, hasCapture = true))
    }

    @Test
    fun unavailableReasonOnlyWhenNothingInTheChosenModeCanAnswer() {
        assertNull(unavailableReason(RouteMode.AUTO, localReady = false, cloudReady = true))
        assertNotNull(unavailableReason(RouteMode.LOCAL, localReady = false, cloudReady = true))
        assertNotNull(unavailableReason(RouteMode.CLOUD, localReady = true, cloudReady = false))
        assertNotNull(unavailableReason(RouteMode.AUTO, localReady = false, cloudReady = false))
    }
}
