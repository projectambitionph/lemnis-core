package com.projectambitionph.lemnis.shared.net

import java.io.IOException
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Copies bytes both ways between [near] and [far] until either side ends, then closes both.
 * Never looks at the bytes: it carries relayed TLS without parsing it.
 *
 * [onTraffic] runs on every chunk with its size (for idle timers and byte counts). [onEnd] runs once, with true when [far]
 * ended first, so the caller knows which side went away.
 */
fun pipe(near: Socket, far: Socket, name: String, onTraffic: (bytes: Int) -> Unit = {}, onEnd: (farEndedFirst: Boolean) -> Unit = {}) {
    val ended = AtomicBoolean(false)
    fun finish(farFirst: Boolean) {
        if (!ended.compareAndSet(false, true)) return
        runCatching { near.close() }
        runCatching { far.close() }
        onEnd(farFirst)
    }
    fun copy(from: Socket, to: Socket, fromIsFar: Boolean) = Thread({
        val buffer = ByteArray(64 * 1024)
        // Whichever side's read ends or fails, or whose write fails, is the side that went away.
        var culpritIsFar = fromIsFar
        try {
            val input = from.getInputStream()
            val output = to.getOutputStream()
            while (true) {
                culpritIsFar = fromIsFar
                val n = input.read(buffer)
                if (n < 0) break
                culpritIsFar = !fromIsFar
                output.write(buffer, 0, n)
                output.flush()
                onTraffic(n)
            }
        } catch (e: IOException) {
            // Closed by the other copy thread (then ended is already set) or a real failure.
        }
        finish(farFirst = culpritIsFar)
    }, "lemnis-pipe-$name-${if (fromIsFar) "in" else "out"}").apply { isDaemon = true; start() }

    copy(near, far, fromIsFar = false)
    copy(far, near, fromIsFar = true)
}
