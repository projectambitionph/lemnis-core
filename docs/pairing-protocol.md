# Pairing protocol: phone ↔ desktop

**Status: built.** Written 2026-10-02 as a draft. §6a (resumable replies) added 2026-11-15.

Scope: a phone and a PC on the same network. Away from home the same pinned TLS runs through a relay
([relay-self-host.md](relay-self-host.md)), which can reach only the two endpoints in §6.

This repo holds the keys, TLS, messages and allow-lists. The gateway, screens, discovery and key storage
described here are part of the apps, which aren't included.

License: this protocol specification is Apache-2.0, so other software may implement it (the code
stays AGPL-3.0). See the [README](../README.md).

---

## 1. What it does

The phone sends chats to the PC's model only when the user picks the PC as the chat's model
(models sheet → Computer); being paired alone never sends a chat there (changed 2026-11-13: the
old automatic "bigger model" routing sent chats away from a loaded phone model). When the PC isn't
reachable, the phone answers on-device within a few seconds and says so. To Lemnis the PC's model
is one more `Capability` behind `JevInterface`, and the fallback is a routing decision.

## 2. Decisions

| # | Question | Decision |
|---|---|---|
| D1 | Transport security | **TLS with mutual authentication, each side pinning the other's certificate fingerprint** (§4). Not Noise. |
| D2 | What a paired phone may use | **Model inference only**: chat completions and a status call. No files, tools, commands, memory or knowledge on the PC (§6). |
| D3 | Hosting default on the PC | **Off.** The PC serves nothing until the user turns on "let my paired devices use this computer's model" (§7). |
| D4 | Tools for the remote model | **None.** Requests are text only, and tools are stripped (§6). |
| D5 | Desktop key storage | **Windows certificate store (`Windows-MY`, DPAPI-protected by the user account)**, falling back to a key file readable only by the user on other OSes (§4.3). |
| D6 | Approval | **Scan the QR on the phone, then approve on the PC after comparing a 6-digit code shown on both screens** (§5). |

## 3. Pieces

```text
Phone                                                 PC
─────                                                 ──
Router (JevInterface)                                 Pairing host  (QR, approval, device list)
 ├─ on-device model                                   Gateway: HTTPS, mutual TLS, port P
 └─ the paired PC's model ─── TLS, both pinned ────►   ├─ GET  /lemnis/v1/status
      (PairedTransport)                                └─ POST /lemnis/v1/chat/completions
                                                            ──► bundled llama-server (loopback, own key)
mDNS browse  ◄──────────── _lemnis._tcp ────────────  mDNS advertise (only while hosting is on)
```

- **`PairedTransport`** in `:core` opens the pinned, mutually authenticated connection. The PC's model
  fits the existing `Capability` contract, so `JevInterface` doesn't change.
- **Gateway** on the PC: a small HTTPS server (the JDK's `HttpsServer`) in front of the
  bundled llama-server. It forwards only the two endpoints below. llama-server itself stays on
  loopback with its own per-run key, so nothing else on the LAN can reach it.

## 4. Identity and transport (D1, D5)

### 4.1 Device identity

Each install generates an **ECDSA P-256 key pair on the device** at first use, with a self-signed
certificate (CN = random device id, 10-year validity; only its key matters). No server is
involved, ever. A device is identified by `fingerprint = SHA-256(certificate public key, DER)`.

- Phone: the key lives in the **Android Keystore** (non-exportable, hardware-backed where the
  phone supports it). JSSE can use Keystore keys for client certificates.
- PC: see 4.3.

P-256 rather than Ed25519, because Android Keystore and JSSE on API 26+ support it everywhere.

### 4.2 The connection

- **TLS 1.3 where available, TLS 1.2 minimum** (Android 8–9 lack 1.3), with ECDHE key exchange and
  AEAD ciphers only (AES-GCM, ChaCha20-Poly1305). Forward secrecy on every session.
- **Mutual authentication by pinning.** Each side's `TrustManager` accepts exactly the
  fingerprints in its paired-devices list and nothing else: no certificate authorities, no
  hostname checks (LAN addresses change; the key is the identity).
- Why not Noise (IK/XX): equally sound, but on the JVM and Android it means a third-party library
  (the Java implementations are small and lightly maintained) for the most security-critical code
  in the app. TLS is built into both platforms, audited, and hardware-accelerated. Pinning gives
  the same "only these two keys" property.

### 4.3 Key storage on the PC (D5)

Preferred: generate the key in the **Windows user certificate store** through the JDK's
`SunMSCAPI` provider (`KeyStore.getInstance("Windows-MY")`). Windows protects it with the user's
login (DPAPI), and other users of the PC can't read it. The bundled runtime then needs the
`jdk.crypto.mscapi` module.

Fallback (macOS/Linux later, or if `Windows-MY` is unavailable): a PKCS#12 file in the app data
folder, readable only by the user.

Impact if the PC's key is stolen: the thief can pose as the PC to the phone on the same LAN and
receive what the phone sends. That is the main reason for D5.

## 5. Pairing (D6)

```text
PC (hosting on)                                Phone
────────────────                               ─────
1. user: Devices → "pair a phone"
2. shows QR: lemnis-pair:v1?id=…&fp=…&addr=…&port=…&code=…
                                               3. user scans it
                                               4. TLS to addr:port, pinning fp from the QR,
                                                  presenting its own certificate
5. pairing endpoint: accepts an unknown client
   cert ONLY here, and only with a live code
                                               6. sends {code, name: "My phone"} over TLS
7. both screens show a 6-digit check code
   = first 4 bytes of SHA-256(fp_pc ‖ fp_phone), mod 1,000,000
8. user compares, taps "approve" on the PC
9. PC stores fp_phone; phone stores fp_pc      ← done; the code is spent
```

- **One-time code:** 128 random bits, single use, expires after 5 minutes or when the QR closes.
  A wrong code ends the attempt; 5 wrong attempts close pairing until the user reopens it.
- **Why the QR is safe to rely on:** it carries the PC's fingerprint, so the phone's very first
  connection is already pinned. A device on the LAN can't intercept it without the PC's private
  key. The code proves the phone saw this QR; the 6-digit check and the approval tap make the
  human the final gate.
- The QR is shown on the PC's screen only. It is never sent anywhere.
- A phone can pair with several PCs and a PC with several phones. Each pairing is separate.

## 6. What a paired device may do (D2, D4)

After pairing, every request is a fresh mutual-TLS connection from a pinned device. The gateway
serves exactly:

| Endpoint | Does | Limits |
|---|---|---|
| `GET /lemnis/v1/status` | Protocol version, PC name, loaded model name and size, busy/idle; for the phone's Server page, RAM used and total and the model files' names and sizes (no paths, at most 64) | Nothing else about the PC |
| `POST /lemnis/v1/chat/completions` | OpenAI-style chat completion, always streamed (SSE), forwarded to llama-server | Body ≤ 256 KB; `messages` (+ `temperature`, `max_tokens`, the `enable_thinking` switch) only; `tools` stripped (D4); one reply at a time, so a second request gets `429 busy` |

Both are for phones. A paired PC gets `403` from them (since 2026-12-26).

Everything else is `404`. No files, commands, model management, memory, knowledge or logs. The
gateway never writes prompt or reply text to disk or logs (it logs only request time, device
fingerprint prefix, status and token counts).

### 6a. Resumable replies (added 2026-11-15)

A dropped connection no longer loses the reply. Same endpoint, same allow-list, nothing new exposed.

- The phone names each chat `POST /lemnis/v1/chat/completions?request=<32 hex, random>`.
- The PC's model writes the reply on its own thread into memory (never disk), one reply per
  device, shared by the home and away doors. The phone's connection only reads from it, so the
  model keeps going if the phone drops.
- After a drop the phone asks again with the same id and `&from=<n>`, the SSE lines it already
  has, and gets the rest of the same reply. A request id the PC already has is never sent to the
  model again. `from > 0` for a reply the PC doesn't have is `404`: the phone keeps what arrived
  and shows "your pc went offline", as before (§9: no silent re-ask).
- The phone counts a line only once the next one arrives, so a line cut off by the drop is asked
  for again.
- While the model is quiet (e.g. reading a long prompt) the gateway sends `: keepalive` every
  10 s. These SSE comments aren't counted, and the phone's read timeout is 45 s, so a dead
  connection is noticed in under a minute.
- The phone retries after 0.5, 1.5, 3, 6 and 10 s (about 20 s), each time finding the PC again
  (another path counts, e.g. away via relay after leaving the Wi-Fi). A reply nobody reads for
  60 s is stopped; a finished one is kept 2 minutes.
- A new request from the same device stops that device's unfinished reply (the user pressed stop,
  or moved on), so it isn't turned away as busy. Other devices still get `429`.
- `status` says `"resume": true`. A phone never resumes against a PC without it, and a phone
  that sends no request id gets the old behaviour (losing it stops the model at once).

Unpairing (either side) deletes the pin. The PC closes that device's open connections at once,
and its next handshake fails.

## 7. Hosting on the PC (D3)

Off by default. Turning it on is an explicit, revocable permission:

> **let my paired devices use this computer's model**
> your paired phones can send chats to the model running here. they can't see your files or
> anything else on this computer. off by default.

While it's on, the PC listens on all LAN interfaces at port **47820** (fixed so the firewall rule
and troubleshooting stay simple; it moves to the next free port if taken, and mDNS carries the real
one) and advertises over mDNS. Windows will ask once whether to allow Lemnis on private
networks. The Devices screen explains that prompt before it appears. While it's off, nothing
listens and nothing is advertised.

## 8. Discovery

- PC advertises `_lemnis._tcp` (JmDNS) with TXT `v=1` and `h=<first 8 bytes of fp_pc, hex>`. No
  user or PC name in the broadcast, so an observer learns only that a Lemnis host exists.
- Phone browses with Android `NsdManager`, matches `h` against its paired PCs, then connects.
  Addresses come from mDNS, falling back to the last address that worked.
- Some routers block mDNS between devices (common on "guest" or "client isolation" networks). The
  phone then tries the last known address; if both fail, the PC counts as offline and the Devices
  screen says why.

## 9. Routing and fallback on the phone

`PreferenceRouter` gains the remote model alongside local and cloud:

- **Picked only (since 2026-11-13):** the PC answers only when the user picked it as the chat's
  model (models sheet → Computer). The earlier automatic rule (prefer a reachable, idle PC with a
  bigger model) is gone; being paired never sends a chat there.
- **Reachability** is a `status` call with a 1.5 s timeout, cached for 10 s and refreshed in the
  background, so choosing a route never waits on the network.
- **Fallback mid-reply:** if the connection drops while answering, the phone first resumes the same
  reply (§6a). Only if that fails is the reply so far kept, marked "your pc went offline", and the
  user can retry on-device with one tap. A silent automatic
  re-ask isn't used, because the on-device model would start the answer again from scratch.
- The chat header shows which engine answered ("on your pc · qwen3-8b" / "on this phone").
- Pure routing logic stays in `:core` and is unit-tested with fake capabilities, like today's
  router.

## 10. Threats and what stops them

| Threat | Result |
|---|---|
| Another device on the Wi-Fi tries to use the PC's model | No pinned certificate: the TLS handshake fails. Pairing needs the QR code and an approval tap on the PC. |
| Someone on the LAN intercepts or alters traffic | Pinned keys on both ends make man-in-the-middle impossible without a private key. Everything is encrypted. |
| Replay of captured traffic | TLS session keys are fresh per connection, and the pairing code is single-use. |
| Downgrade to weak TLS | TLS 1.2 is the minimum, with AEAD ciphers only; anything else is refused. |
| Stolen phone | It can use the PC's model and sees nothing else (§6). The user unpairs it from the PC. The phone's key can't be copied out of the Keystore. |
| Stolen or copied PC key | Covered by D5: it is protected by the Windows login. |
| Malicious paired device sends crafted prompts | It gets model output only; the PC runs no tools or commands for it. Oversized bodies are refused, and one reply at a time stops it from hogging the PC. |
| Prompt injection through PC replies | Replies are model text, treated like any model output. The phone runs no tools on the remote model's behalf (D4). |
| Tracking through mDNS | The broadcast carries no names, only a fingerprint prefix that is useless without pairing. |
| Version mismatch | Protocol `v` is checked in the QR and in `status`; a mismatch shows "update lemnis on <device>". |

## 11. Privacy promise

What leaves the phone:

| What | Where it goes | Default |
|---|---|---|
| Chats with your PC's model | your own paired computer, encrypted | off until you pair |
