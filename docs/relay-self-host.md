# Running the Internet Server yourself

The Internet Server is the `relay/` program. It passes encrypted bytes between a phone and its PC.
It can't read them, because TLS runs end to end inside it. It runs on any machine with Java 17,
whether that's your own hardware, a friend's machine or a VPS. Oracle is just one free place to run it.

## 1. Check you can host at home

The relay must be reachable from the internet. Phones and PCs connect out to it.

1. Open your router's status page and note its WAN / internet address.
2. Open whatismyip.com from any device at home.
3. If the two match and don't start with `100.64`–`100.127`, you have a public address and can
   host at home. If they differ, you're behind CGNAT. Nothing at home can be reached from
   outside, so run the relay on a VPS or ask your ISP for a public or static address. Every
   step below is the same either way.

## 2. Build it

On the PC with this repo:

```
.\gradlew.bat :relay:installDist
```

On Linux or macOS: `./gradlew :relay:installDist`.

This makes `relay/build/install/relay/`, containing `bin/relay` and `bin/relay.bat` plus `lib/`.
Copy that whole folder to the machine that will run it. That machine needs Java 17 or newer
(`java -version`).

## 3. Give it a stable name

The relay link contains the host, so if your home address changes, the link breaks.

- **Home address that changes:** set up a free dynamic DNS name (DuckDNS, No-IP, or your
  router's built-in DDNS) and use that name as `--host`.
- **Static address or VPS:** the IP works, but a name is still easier to move later.

## 4. Open the port

The relay listens on TCP **47830** by default. The port in the link is the port it listens on, so
use the same number everywhere.

- **At home:** in the router, forward TCP 47830 to the relay machine's LAN address. Give that
  machine a fixed LAN address (DHCP reservation) so the forward doesn't go stale.
- **On the relay machine's firewall:** allow inbound TCP 47830.
  - Windows: `New-NetFirewallRule -DisplayName "Lemnis relay" -Direction Inbound -Protocol TCP -LocalPort 47830 -Action Allow`
  - Linux (ufw): `sudo ufw allow 47830/tcp`
- **VPS:** also open the port in the provider's network rules (on Oracle, the subnet's security
  list).
- If some networks block unusual ports, run it on 443 with `--port 443`. On Linux, ports below 1024
  need extra permission, e.g. `sudo setcap cap_net_bind_service=+ep $(readlink -f $(which java))`.

## 5. Run it

```
bin/relay --host yourname.duckdns.org --data ./relay-data
```

Options:

| Option | Meaning |
|---|---|
| `--host` | Name or IP that phones and PCs use to reach it. Required. |
| `--port` | Port to listen on. Default 47830. |
| `--data` | Folder for the relay's key, made on first run. **Keep it:** a new key means a new link. |
| `--quota-gb` | Monthly limit per PC, in GB. Default is no limit. |

On start it prints:

```
lemnis relay listening on port 47830
relay link (paste into Lemnis on your PC: Server -> Internet Server -> Set up):
lemnis-relay:v1?host=yourname.duckdns.org&port=47830&fp=…
```

It logs only counts, never addresses or content.

### Keep it running

**Linux (systemd).** Create `/etc/systemd/system/lemnis-relay.service`:

```
[Unit]
Description=Lemnis relay
After=network-online.target

[Service]
WorkingDirectory=/opt/lemnis-relay
ExecStart=/opt/lemnis-relay/bin/relay --host yourname.duckdns.org --data /opt/lemnis-relay/relay-data
Restart=always

[Install]
WantedBy=multi-user.target
```

Then `sudo systemctl enable --now lemnis-relay` and `journalctl -u lemnis-relay` to see the link.

**Windows.** Use Task Scheduler to start `bin\relay.bat` with the same arguments "At startup",
and set "Run whether user is logged on or not".

## 6. Connect Lemnis

This part needs the Lemnis apps, which aren't in this repo.

1. On the PC, open **Server**, set Connection to **Internet Server** and paste the link into
   **Set up**.
2. The dot turns green once the PC has registered with the relay.
3. Open Lemnis on each phone once while it's on home Wi-Fi. The phone learns the relay from the
   PC then, and uses it whenever it can't reach the PC directly.

## Relay on your home network

If the relay runs inside your home network, the PC reaches it at your public address from inside
your home. That needs NAT loopback (hairpin NAT). Many routers support it, some don't. If the PC
shows "Can't reach it" while a phone on mobile data can reach the relay's port:

- With a DNS name: on the PC, add a hosts-file line pointing the name at the relay machine's LAN
  address (`C:\Windows\System32\drivers\etc\hosts`, e.g. `192.168.1.20 yourname.duckdns.org`).
- With a bare IP there's no workaround. Use a DNS name.

## Check it works

- Phone on mobile data with Wi-Fi off: pick the PC model and send a message.
- Stop the relay: home Wi-Fi chats still work.
- Restart the relay: the link is unchanged and the PC reconnects by itself.
