# Lemnis: pairing, routing and relay

Lemnis is a private AI system for your phone and PC.

This repo is part of it: the code that pairs the two devices, chooses which model answers, and relays
traffic when you're away from home. **The apps are not included**, so you can't build Lemnis from here.

## The app

<p>
  <img src="docs/images/chat.png" width="24%" alt="Chat answering why the sky is blue, using a model on the phone">
  <img src="docs/images/models.png" width="24%" alt="Models page with memory use and downloaded models">
  <img src="docs/images/library.png" width="24%" alt="Library page with offline Wikipedia and other references">
  <img src="docs/images/server.png" width="24%" alt="Server page showing a paired home PC online">
</p>

Chat, models, offline library and a paired PC. These are from a demo that copies the phone app, with sample data.

## How the parts fit

```mermaid
flowchart LR
    subgraph private1 [Private]
        PhoneApp[Phone app]
    end
    subgraph public [In this repo]
        Routing[Routing: which model answers]
        Pairing[Pairing: keys and encryption]
        Relay[Relay: passes encrypted data]
    end
    subgraph private2 [Private]
        PcApp[PC app]
    end
    PhoneApp --> Routing
    Routing --> Pairing
    Pairing -->|home Wi-Fi| PcApp
    Pairing -->|away from home| Relay
    Relay --> PcApp
```

## Case studies

- [Reaching your PC from anywhere, without trusting the middle](docs/case-studies.md#1-reaching-your-pc-from-anywhere-without-trusting-the-middle)
- [From 39 seconds to 1.5 for the first word](docs/case-studies.md#2-from-39-seconds-to-15-for-the-first-word)
- [Changing models without changing the app](docs/case-studies.md#3-changing-models-without-changing-the-app)

## What's here

| Path | What it is |
|---|---|
| `core` `jev/` | Routing: `JevInterface`, the routers, and the splitter that separates a model's reasoning from its answer |
| `core` `shared/pairing/` | Device identity, pinned TLS, and the messages a phone and PC exchange |
| `core` `shared/remote/` | The relay protocol, what is reachable through it, and choosing a path to the PC |
| `core` `shared/net/` | Copying bytes between two sockets |
| `relay` | The relay as a program you can host |
| [docs/pairing-protocol.md](docs/pairing-protocol.md) | The pairing protocol |
| [docs/relay-self-host.md](docs/relay-self-host.md) | How to host the relay |

## Empty folders

The other folders match the layout of the private Lemnis repo, to show how the whole project is organised.
They are empty on purpose: each holds only a `.gitkeep` file, because Git does not store empty folders.

## How pairing keeps traffic private

- Each device is identified by its own key. No certificate authority or account is involved.
- The PC's QR code carries its key fingerprint and a one-time code, so the phone's first connection is already pinned.
- Both screens show a 6-digit code made from the two keys, to compare before approving.
- After that, each side accepts only keys it has paired with, over TLS 1.2 or 1.3 with forward-secret ciphers.
- A phone's chat request is rebuilt from an allow-list: text messages and a few settings. Tools and images don't get through.
- Through the relay, only the status and chat calls are allowed.
- This repo holds those rules. The apps show the codes and apply the rules.

## What the relay can see

- It can't read chats: the phone and PC run their own pinned TLS inside the connection.
- It does see both IP addresses, the PC's relay id, and when and how much data passes.
- The program logs counts, not addresses, ids or content.

## Build and test

Needs JDK 17. On Windows use `gradlew.bat`.

```bash
./gradlew build
```

## Run the relay

```bash
./gradlew :relay:installDist
relay/build/install/relay/bin/relay --host relay.example.org
```

It prints the link the PC app needs. [The hosting guide](docs/relay-self-host.md) covers ports, names and running it as a service.

## How it was built

- Written with Claude Code; most commits name the model as co-author.
- The history is filtered from the private Lemnis repo: only these files, with commit messages reworded and personal details removed.
- Dates are the original ones. Older commits don't all build, because they used code that isn't here.
- Rules are kept as plain functions, so tests can check them without a model or a phone.
- The pairing and relay tests make real TLS connections on the local machine.

## Security

See [SECURITY.md](SECURITY.md).

## Licences

- Code: [AGPL-3.0](LICENSE).
- The pairing and relay protocol specifications: [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0), so other software can implement them.
- The Lemnis name and logo are not covered. See [TRADEMARKS.md](TRADEMARKS.md).
