# Case studies

Three problems from building Lemnis. Where the code is in this repo, it is linked. The rest is in the private apps.

## 1. Reaching your PC from anywhere, without trusting the middle

**Problem.** The phone can use a bigger model on your PC, but only if it can reach the PC. Away from home it often can't: many internet providers share one public address between homes, so nothing outside can connect in.

**First version.** The PC opened a port on the router and the phone connected straight to it, with a relay as the backup. That meant several kinds of path, each with its own code and settings.

**Decision.** Remove the direct paths. The phone tries home Wi-Fi first, then one relay that both devices connect out to.

```mermaid
sequenceDiagram
    participant Phone
    participant Relay
    participant PC
    PC->>Relay: Register, signed with the PC's relay key
    Phone->>Relay: Connect me to this PC
    Relay->>PC: A phone is waiting
    PC->>Relay: Open a new connection for it
    Note over Phone,PC: The phone and PC now run their own TLS inside the relay's connection
    Phone->>PC: Chat request, encrypted end to end
    PC->>Phone: Reply, encrypted end to end
```

**How it stays private**

- The phone and PC accept only the keys they saw when pairing, so the relay can't pose as either one.
- Pairing itself never works through the relay. Only the status and chat calls do.
- The relay still sees both IP addresses, and when and how much data passes.

**Result.** The tests run a real relay on one machine with real TLS. They check that a paired phone gets its answer, an unpaired one is refused by the PC, and a relay with the wrong key is rejected.

**Not done yet.** No outside security review.

**Code:** [Relay.kt](../core/src/main/kotlin/com/projectambitionph/lemnis/shared/remote/Relay.kt), [Reach.kt](../core/src/main/kotlin/com/projectambitionph/lemnis/shared/remote/Reach.kt), [RelayTest.kt](../core/src/test/kotlin/com/projectambitionph/lemnis/shared/remote/RelayTest.kt)

## 2. From 39 seconds to 1.5 for the first word

**Problem.** On a phone, a small model took 38.7 seconds to show its first word. Sometimes it showed nothing at all.

**Cause.** The model was reasoning before it answered, by default, and the app didn't show that. For a plain "hello" it even put its answer in the hidden part.

**Decision.** Measure first, then keep only the changes that show up in the numbers.

| Qwen3 1.7B on a Galaxy A56 | First word | Whole reply |
|---|---|---|
| Processor, reasoning on (the old default) | 38.7 s | 46.6 s |
| Processor, reasoning off | 3.9 s | 12.9 s |
| Graphics chip, reasoning off | 1.5 s | 5.8 s |

Measured 29 September 2026 with a prompt of about 115 tokens.

**The catch.** On a cheaper phone, the larger models loaded on the graphics chip and then failed on the first message. The app now falls back to the processor when that happens. That phone is still slow: 14 to 30 seconds to the first word.

**Result.** Reasoning became a choice instead of a hidden cost, and the app now separates it from the answer.

**Code:** [ThinkTagSplitter.kt](../core/src/main/kotlin/com/projectambitionph/lemnis/jev/ThinkTagSplitter.kt) does the separating for models that write their reasoning inline. The speed work is in the private app.

## 3. Changing models without changing the app

**Problem.** Lemnis can answer with a model on the phone, on your PC or in the cloud. Any of them can be offline, out of credit or refuse.

**Decision.** Put them all behind one small interface, and keep the choice of which one answers separate from running it. The choice can then be tested without loading a model.

**The hard part.** When to switch. If a model fails before writing anything, the next one is tried. If it fails halfway, the error is shown instead, because joining two models' answers would be misleading.

**Result.** The rule is about 50 lines, with a test for each case.

**Code:** [JevInterface.kt](../core/src/main/kotlin/com/projectambitionph/lemnis/jev/JevInterface.kt), [FallbackRouter.kt](../core/src/main/kotlin/com/projectambitionph/lemnis/jev/FallbackRouter.kt), [FallbackRouterTest.kt](../core/src/test/kotlin/com/projectambitionph/lemnis/jev/FallbackRouterTest.kt)
