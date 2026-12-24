# swissnet — a Linux DDoS bot that hides its C2 behind DNS-over-TLS and carries a remote shell

*[@its_pickle_rickk](https://infosec.exchange/@its_pickle_rickk) · Phoenix A honeypot project · captured
2026-11-17 · published 2026-12-05 · revision 5 (2026-12-24), see [CHANGELOG.md](CHANGELOG.md)*

*A malware field note. A Linux DDoS bot that resolves its C2 over DNS-over-TLS, hides that C2 behind a
non-standard ChaCha20-Poly1305 config, and carries a `/bin/sh` remote-shell command behind the flood
commands. I reverse-engineered it statically, then confirmed its start-up behaviour in an isolated lab.*

---

## TL;DR

**swissnet** is a Linux DDoS bot. I found no public write-up of the first build. Antivirus engines label it
Mirai; I found no Mirai code in it (section 10). A second build appeared in December 2026 (section 11). I
compared it with the published analysis of the Ngioweb proxy botnet, and it does not match. Three things
make the first build worth writing up:

1. **It resolves its C2 entirely over DNS-over-TLS (DoT).** The C2 domain never appears in a cleartext DNS
   query — the bot talks TLS on `:853` to a rotating set of public resolvers, with **no certificate validation** and **no cleartext fallback**. Passive DNS and most network monitoring never see the name.
2. **It hides the C2 domain in the binary behind a bespoke ChaCha20-Poly1305** that is subtly *non-standard*
   (the keystream is consumed from offset 0 for **both** the Poly1305 key and the plaintext, so stock
   ChaCha20-Poly1305 libraries never match). I broke it without re-implementing the cipher — see
   **"The reusable idea"** below.
3. **It is not just a flooder.** Behind the eight flood commands sits `0x19` = `fork()` + `/bin/sh -c <cmd>`
   with output streamed back: a general remote shell. Together with the DoT resolution, the encrypted config
   and channel, and the browser-like L7 traffic, that is more engineering than a flooder needs. It is an
   access tool as well as a DDoS bot.

**Detection.** Caught through an exposed-Docker (`:2375`) decoy on 2026-11-17. The readings I have on record: **4 of 72** engines for the x86-64 build
(2026-11-29) and **19 of 72** for the aarch64 build (2026-12-01), both under generic Mirai/DDoS labels.

**Method.** Mostly static analysis. I also ran the x86-64 build in an isolated lab VM with no route to the
internet, in two runs, to watch its start-up, name resolution and first contact with a stand-in server; it
was never sent a command. A few
details of the live protocol (the server's registration reply and its keepalive) come from a connection to
the C2 (section 12). Claims below are marked *(lab)* where observed in a lab run, *(code)* where
read from the binary, *(sensor)* where recorded by my honeypots and *(public)* where taken from public
records.

---

## 1. Identification & build

- musl-static, stripped **x86-64** ELF; an **aarch64** sibling was recovered too (same markers). Multi-arch,
  named per-architecture `<arch>sr` (e.g. `x86sr`, `a64sr`) by the loader.
- Strings are in the clear (not packed) — which is how the protocol and persistence fell out quickly once
  the config crypto was solved.
- No embedded credential or exploit table and no auto-run scanner → **loader-delivered, not a self-spreading
  worm**. The scanner is **operator-gated** (only launched by a flood opcode), not fired on startup.

## 2. Delivery & spread

Delivered through the classic **exposed Docker Engine API on `:2375`**: create/exec a container, `chroot`
onto the host filesystem, drop and run the arch-appropriate `<arch>sr` build pulled from an HTTP loader.
`argv[1]` is a free-text **beacon tag** (campaign/label; defaults to `"default"`). This is commodity
delivery — the sophistication is all in the bot, not the drop.

## 3. Headline #1 — C2 resolution over DNS-over-TLS

The bot never issues a cleartext DNS query for its C2. Instead it opens **TLS on port 853** (DoT) to a
rotation of public resolvers and asks them to resolve the (decrypted) C2 domain:

- **Resolvers, in order:** `9.9.9.9`, `1.1.1.1`, `8.8.8.8`, then `4.4.8.8`. In the lab it tried all four in
  that order on every cycle, about one cycle per second while nothing answered, and never gave up. *(lab)*
- **`4.4.8.8` is the odd one.** The first three are well-known public resolvers. `4.4.8.8` is not one I can
  identify; it reads like a transposition of Google's `8.8.4.4`, which does not appear anywhere in the
  binary. It was the author's typo: the December build has `8.8.4.4` in its place. A connection to
  `4.4.8.8:853` is something no ordinary client makes.
- **Its TLS client is distinctive and constant.** Every handshake was identical: TLS 1.3 only, no server
  name, three cipher suites with ChaCha20-Poly1305 first, x25519 only, and an ALPN value of `http/1.1`, which
  is not what DNS-over-TLS clients send. JA3 `2163b8136369ca58fec40c0fd708e6ef`, JA4
  `t13i0306h1_55b375c5d22e_9d121e259885`. I did not identify which TLS implementation it is. *(lab)*
- **No cleartext fallback and no hardcoded address.** When DoT failed in the lab, the bot never resolved its
  C2 and never made a connection to port 443 at all. Blocking outbound DoT from servers disarms it. *(lab)*
- **It offers more than it can do.** Its ClientHello lists three cipher suites, but it can only perform one,
  ChaCha20-Poly1305. When my stand-in resolver chose an AES suite, the bot reset the connection every time;
  when the resolver chose ChaCha20-Poly1305, the handshake completed. *(lab)*
- **The certificate is not validated.** With the right cipher, the bot completed the handshake against a
  self-signed certificate and went on to send its query. So the encryption is there to hide the name from
  observers, not to authenticate the resolver. This also means a network that intercepts outbound TLS could
  read the query, provided its proxy negotiates that one cipher. *(lab)*
- **The query, observed.** Inside the session the bot asks for an A record for the C2 name with a fixed
  transaction ID `0x1234` and recursion desired, twice per cycle on separate connections. A passive sensor
  cannot see any of that; it sits inside TLS. *(lab)*

The effect: a defender watching DNS sees nothing, and the C2 name cannot be read off the wire. What remains
visible is the connection pattern and the handshake.

## 4. Headline #2 — the bespoke, non-standard ChaCha20-Poly1305

The C2 domain is stored encrypted in the binary, and the live control channel uses the same AEAD. It looks
like ChaCha20-Poly1305 (and tooling flagged ChaCha/Poly primitives), but it would not decrypt under any
standard library — because it **isn't** standard:

- In RFC 8439, the first 32 bytes of the keystream (block counter 0) derive the one-time **Poly1305 key**, and
  the *plaintext* is encrypted starting at block counter **1**. swissnet instead consumes the keystream from
  **offset 0 for both** the Poly1305 key **and** the data. That one deviation is why stock implementations
  fail at every offset.
- The embedded config uses a **fixed (zero) nonce**; the wire channel uses a per-frame random nonce.
- The 32-byte key is embedded **directly in `.rodata`** and used as-is, with no key derivation. *(I document the key's role and location and do not publish the key value.)*

**Frame format** (both directions): `[2-byte big-endian length][12-byte nonce][ciphertext][16-byte tag]`.
The length field counts the ciphertext only: the first message I captured in the lab was 59 bytes, starting
`00 1d` (29), and 2 + 12 + 29 + 16 = 59. *(lab)*
The beacon plaintext is a simple space-delimited host profile (`arch host flag mem mem cpus`). The C2
answers with a short registration ack echoing the bot's own external IP, then periodic keepalive pings.

## 5. The reusable idea — the emulation-oracle trick

Rather than re-derive or re-implement the odd cipher by hand, I **ran the sample's own crypto functions
inside a CPU emulator** ([Unicorn Engine](https://www.unicorn-engine.org/)) as pure oracles: feed in
key + ciphertext, let the sample's *own* code produce the plaintext, read it back out. The Poly1305 tag
verified on the first try, which confirmed the whole scheme was right.

This is the genuinely portable lesson: **for any malware with emulatable, self-contained crypto routines,
you don't need to port or out-think the algorithm — you can borrow the binary's own implementation as an
oracle.** No detonation, no network, no risk of the sample doing anything but arithmetic in a sandbox.

## 6. Attack capability & command protocol

After registration, commands are dispatched by a one-byte opcode. The complete set of commands the bot
accepts, from its dispatch routine *(code)*:

| Opcode(s) | Capability |
|---|---|
| `0x01`, `0x03`, `0x04` | Housekeeping: ping/status, stop all attacks, reset |
| `0x10`–`0x14` | **Five L3/L4 raw-socket floods** (`SOCK_RAW` + `IP_HDRINCL`, source-IP spoofing) |
| `0x15`–`0x17` | **Three L7 HTTP/HTTPS floods** — `0x16` resolves the *victim* domain via the bot's own DoT |
| `0x18` | Single-IP flood + the (otherwise-dormant) SYN scanner |
| `0x19` | **`fork()` + `/bin/sh -c <cmd>`, stdout streamed back — remote shell** |
| `0x1a` | Fetch / self-update |
| `0x1d` | Custom-payload flood + loader-seed |
| `0x1e` | Control (stops the scanner) |

`0x1b` is not handled at all, and `0x1c` is not a command: it is the frame type the bot uses to send shell
output back.

**The L7 "bypass" is traffic *realism*, not challenge-solving.** The bot emits a high-fidelity Chrome
fingerprint — client-hint and `Sec-Fetch-*` headers from internally-consistent tables, a ~9-entry UA pool,
a real TLS handshake with keep-alive pipelining, and an HTTP/2 preface. There is **no JavaScript engine and
no CAPTCHA / `cf_clearance` solver** — it defeats naive filters by *looking* like a browser, not by passing
an interactive challenge. Worth being precise about, because "bypass" bots are routinely over-claimed.

The standout is **`0x19`**: a flooder that also ships a general remote-shell backdoor is a different threat
class than a booter bot.

## 7. Persistence & evasion

- **Memory-resident, no persistence.** No init script, no cron, no self-copy — it survives a reboot only via
  re-infection. A ten-minute lab run as root confirmed it: nothing was written to cron, systemd, init or
  shell profiles. The binary stayed where it was dropped and did not delete itself. *(lab)*
- The `.wdt` file it creates is a **`flock` single-instance lock**, not a watchdog.  The code lists
  four locations; in the lab it used the first that worked, `/dev/.wdt` (empty, mode 0600), and created no
  others. *(lab)*
- The process shows as **`[net-worker]`**, brackets included, with its command line overwritten to match, and
  is re-parented to init. It sets `oom_score_adj = -1000` so the kernel kills it last. *(lab)*
- At start-up it already holds an open pseudo-terminal pair, ready for the remote-shell command. *(lab)*
- The code also raises a batch of `/proc/sys` network limits for high-volume flooding. I did not see those
  change in the lab run, where no attack was ever commanded, so that is read from code only. *(code)*

## 8. Indicators of compromise

IOCs are **defanged**. A reboot clears the memory-resident process but not the network behaviour.

| Category | Indicator |
|---|---|
| **C2** | `swissnet711911[.]top` → `195.178.110[.]90`, **TCP 443 (raw, not TLS)**. The domain still resolved to this address on 2026-12-23 and third-party scan data last showed the host up on 2026-12-04 *(public)*. I have not checked whether the control port answers since November. |
| **Delivery** | Exposed Docker API (`:2375`): container `exec` + `chroot /host`, from `77.239.124[.]252`. Loader `77.239.124[.]124:8085`, paths `/x86sr` and `/a64sr` (those paths retired by 2026-11-24; the address stayed in use, section 11). `argv[1]` = beacon tag. |
| **DoT resolution** | Outbound TLS 1.3 on **:853** to `9.9.9.9`, `1.1.1.1`, `8.8.8.8` and `4.4.8.8`, in that order, about once a second while unanswered; no server name; ALPN `http/1.1`; certificate not validated; no cleartext-DNS fallback. Inside the session: A query, transaction ID `0x1234` |
| **DoT client fingerprint** | JA3 `2163b8136369ca58fec40c0fd708e6ef` · JA4 `t13i0306h1_55b375c5d22e_9d121e259885` |
| **C2 link** | Connects about 2 seconds after resolving, sends one message at once (59 bytes in the lab), waits about 70 seconds for a reply, then closes, resolves again and reconnects, without backoff. Message layout `[2-byte ciphertext length][12-byte nonce][ciphertext][16-byte tag]`; first byte `0x00`, where TLS would send `0x16`. Non-standard ChaCha20-Poly1305 (keystream offset 0 for both the Poly1305 key and the data). |
| **Host — files/proc** | lock file `/dev/.wdt` (fallbacks from code: `/var/tmp/`, `/data/local/tmp/`, `/mnt/mtd/`); process and command line **`[net-worker]`**, parent PID 1; `oom_score_adj=-1000`; an open `/dev/ptmx` pair at start-up |
| **L7 flood traffic** | Chrome client-hint + `Sec-Fetch-*` header set with a ~9-entry User-Agent pool; `PRI * HTTP/2.0` preface; raw-socket floods with spoofed sources |
| **Samples (SHA-256)** | `x86sr` `266fe91a1f1747cd65b57c603f43c3f641ca9cfed2cca342d0569334f1418bf3` · `a64sr` `637dc9b1d0792ccfcedb9f8e7d0aa594f463c918af4b73bfc1d25463a85f6bdc` |

When I checked on 2026-12-05, none of the C2 or loader addresses appeared on ThreatFox or URLhaus.

## 9. Detection

Rule files are in [`detection/`](detection/).

- **YARA** ([`detection/swissnet.yar`](detection/swissnet.yar)): matches the ELF on its `.wdt` lock paths
  together with the `[net-worker]` process name. It compiles cleanly (YARA 4.5.0), matches both first-build files (x86-64 and aarch64) on
  disk, matches the running process's memory, and matched nothing else in my store of other captured malware.
  **It does not match the December build** (section 11): all seven of its strings are renamed there or moved
  into the encrypted configuration.
- **Suricata** ([`detection/swissnet.rules`](detection/swissnet.rules)): the DoT client's JA3 on port 853;
  DoT to `4.4.8.8`; the C2 domain and address; and a hunt rule for the C2 framing on port 443. The
  `4.4.8.8` rule and the domain and address rules are for the first build only. The JA3 rule does not match the December build, whose JA3 is
  `c41aae43cb1ed5aa0f8d13004632e3fc` (section 11). I could not test the framing rule against it: in the lab
  the December build never got as far as contacting its C2.
- **Captures**, both from the lab and sanitized (lab or neutral addresses, MAC addresses and timestamps
  neutralised, TCP checksums zeroed, so replay with checksum validation off, `-k none`):
  - [`detection/swissnet_dot_clienthello.pcap`](detection/swissnet_dot_clienthello.pcap): one DoT connection
    attempt to `4.4.8.8:853`, reduced to the TCP handshake, the bot's ClientHello and its reset, with the
    random fields in the ClientHello zeroed. It reproduces the JA3 and JA4 above.
  - [`detection/swissnet_c2_first_message.pcap`](detection/swissnet_c2_first_message.pcap): the bot's first
    message to a stand-in C2 on port 443, and its close about 70 seconds later when nothing answers. The
    message is encrypted; the machine it came from had a neutral hostname.

**The best hunting signals**, none of which needs a sample or is cleared by a reboot:

1. **A server making DNS-over-TLS connections** on port 853, repeatedly and to all four resolvers in turn,
   above all to `4.4.8.8` (first build only; the December build uses `8.8.4.4`). Servers rarely speak DoT,
   and nothing legitimate targets `4.4.8.8`.
2. **The DoT client's handshake.** Both builds send a TLS 1.3 ClientHello to port 853 with no server name
   and ALPN `http/1.1`. The JA3 and JA4 above are the first build's; the December build's
   are in section 11.
3. **A non-TLS byte stream on TCP 443.** The C2 link uses port 443 without speaking TLS: the first client
   byte is `0x00`, not a TLS record header, and an unanswered bot retries about every 70 seconds, each time
   after a fresh round of DoT.
4. **A process named `[net-worker]`** that is not a kernel thread (it has an executable and open sockets),
   holding a lock on `/dev/.wdt` (first build; the December build's process is `package_daemon`).

**What has been tested** (Suricata 7.0.3; all five rules load without errors):

- *Seen to fire on real lab traffic:* the `4.4.8.8` rule and the JA3 rule, each also on the published DoT
  capture; and the framing hunt rule, on the bot's real first C2 message and on the published capture of it.
- *Confirmed silent, as intended:* the C2 domain rule. The bot's own lookup is inside TLS, so that rule only
  catches other software resolving the name.
- *About the framing hunt rule:* it fires on the real message and stays silent on a TLS ClientHello. It is a
  hunt rule: other protocols on port 443 could share the layout.
- *Not testable in the lab:* the C2 address rule, since the bot was pointed at a lab address.

## 10. Confidence & caveats

- **Confirmed in the lab:** the DoT resolver rotation including `4.4.8.8`; the TLS client's fingerprint; that
  the certificate is not validated; the DNS query and its fixed transaction ID; the absence of any fallback
  when DoT fails; the first C2 message, its layout and the retry timing; the process name, lock file and
  `oom_score_adj`; the absence of persistence.
- **From static analysis of the x86-64 build:** the config-crypto break (the authentication tag verified);
  the command set including the `0x19` remote shell and the operator-gated scanner; the C2 framing; and the
  "bypass = realism, not challenge-solving" finding.
- **No evidence of Mirai code.** Two routines resemble Mirai's in structure, as they resemble many IoT bots':
  a raw SYN scanner (random targets, an exclusion table, hand-built SYN packets) and a routine that walks
  `/proc` and kills other bots. I checked four of Mirai's mechanisms against its published source, not all of
  it. Mirai detects another copy of itself by binding port 48101 (`bot/main.c`); this bot takes a file lock on
  `/dev/.wdt`, and that port number does not occur in its binary. Mirai hides its strings and its list of
  logins behind a fixed four-byte key (`bot/table.c`, `bot/scanner.c`); that key does not occur in the binary,
  there is no list of logins, and the configuration is protected by an authenticated cipher. The scanner's
  random-number routine is the one point of likeness: Mirai's is a four-word xorshift with shifts of 11, 8
  and 19 (`bot/rand.c`); this bot's is the textbook 32-bit xorshift with shifts of 13, 17 and 5. *(code)*
- **Not done or not known:** the server's side of the C2 exchange was not reproduced in the lab; no command
  was ever sent to the bot, so the floods, the
  shell and the scanner are described from code; the exact method label for each of the five L3/L4 workers
  was not individually decoded; the aarch64 sibling is confirmed by shared markers and by the YARA rule, not
  independently decompiled or run; which TLS implementation the DoT client uses.
- **Naming:** "swissnet" is my label, from the first build's C2 name.

## 11. A second build (December 2026)

A second build reached my honeypots in December. It is the same program moved on.

**Delivery** *(sensor)*

| | |
|---|---|
| Seen | 8, 9 and 13 December 2026 |
| Method | Telnet sessions from `77.239.124[.]124`, the loader address of the first build. The first build came through an exposed Docker API. |
| Volume | a few dozen sessions |
| What arrived | two 32-bit ARM variants, one of them with a RandomX miner; both were rebuilt the same day (9 December). |
| Marker | before downloading, the delivery checks for a file `.ol.log` in `/tmp`, `/dev`, `/`, `/mnt/mtd`, `/mnt/mtdblock` and `/mnt`. The name is in the delivery commands, not in the bot. |

I compared the December build with the published analysis of Ngioweb, a documented proxy-botnet family (Netlab 360, "An Analysis of Linux.Ngioweb Botnet",
June 2019) and it does not match. Ngioweb encrypts its traffic with AES behind a 16-byte header carrying a
fixed marker, finds its servers through a domain-generation algorithm over ordinary DNS, and exists to relay
other people's traffic. This build has none of those: no such header or key in the file, one fixed C2 name
resolved over DNS-over-TLS, and ChaCha20-Poly1305 for its traffic. I did not compare it with later Ngioweb
variants. *(code, public)*

**What it keeps** *(code)*

- The same non-standard ChaCha20-Poly1305 construction, for the configuration and for the control channel.
- The `.wdt` lock file and the `oom_score_adj` setting.
- C2 resolution over DNS-over-TLS on port 853 with the fixed transaction ID `0x1234`. In a lab run the
  December build tried `8.8.8.8:853` first, then `8.8.4.4`, `9.9.9.9` and `1.1.1.1`, each with a TLS 1.3
  handshake. *(lab)*
- The loader address.

**What it changes** *(code)*

| | First build | December build |
|---|---|---|
| Architecture | x86-64, aarch64 | 32-bit ARM |
| C2 name | `swissnet711911[.]top` | `ordercatgo[.]duckdns[.]org` |
| Process name | `[net-worker]` | `package_daemon`; the miner variant also carries the name `[kworker/u4:9]` |
| Resolvers | `9.9.9.9`, `1.1.1.1`, `8.8.8.8`, `4.4.8.8`, in that order | `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `1.1.1.1`, in that order *(lab)* |
| DoT client | three cipher suites; JA3 `2163b8136369ca58fec40c0fd708e6ef` | fifteen cipher suites; JA3 `c41aae43cb1ed5aa0f8d13004632e3fc`, JA4 `t13i1514h1_8daaf6152771_598b4460cd97` *(lab)* |
| Lock-file paths, `oom_score_adj` path | readable in the file | inside the encrypted configuration |
| Command `0x19` | remote shell | absent from one variant; in the miner variant it starts a network relay |
| Mining | none | the miner variant takes its pool and wallet from the C2 |
| Persistence | none *(lab)* | `/etc/rc.local`, and a copy of itself in `/tmp`, `/var/tmp`, `/dev/shm` or `/data/local/tmp` |

**Its control server** *(public)*

| | |
|---|---|
| Name | `ordercatgo[.]duckdns[.]org`, TCP 443 |
| Movement | re-pointed to a new address between 15 and 22 December 2026 |
| Where | a hosting provider's range (announced by AS19318) registered in early December |
| Third-party scan data | none for the new address |

I publish the name and not the addresses it has pointed to. I know them only as answers to that name, and a
dynamic-DNS name can be pointed at anyone's machine.

As of 23 December 2026 the name still resolved to the new address. I have not checked whether a control
server answers at that address, and I have seen no deliveries of this build since 13 December.

**Indicators for the December build**

| Category | Indicator |
|---|---|
| **C2** | `ordercatgo[.]duckdns[.]org`, TCP 443 |
| **Process** | `package_daemon`; in the miner variant also `[kworker/u4:9]` |
| **Delivery** | Telnet from `77.239.124[.]124`; marker file `.ol.log` in the six directories above |
| **DoT resolution** | TLS 1.3 on **:853** to `8.8.8.8`, `8.8.4.4`, `9.9.9.9` and `1.1.1.1`, in that order; no server name; ALPN `http/1.1`; transaction ID `0x1234` |
| **DoT client fingerprint** | JA3 `c41aae43cb1ed5aa0f8d13004632e3fc` · JA4 `t13i1514h1_8daaf6152771_598b4460cd97` |

## 12. What the control server did with a client that was not a bot

In mid-November the first build's control server accepted my client and kept a session. The client sent no
attack traffic. Within about a day the server began refusing it at
registration, and it refused a second, fresh client the same way. I did not determine why: the operator may
have been screening clients, or the server's key or build may have changed. The December build's own code,
from start-up to registration, contains no check for a debugger, a virtual machine or a honeypot. *(code)*

## Revision history

See [CHANGELOG.md](CHANGELOG.md).

---

*Analysed from honeypot captures: static analysis, plus contained lab runs in which the samples were never
sent a command. Detection content is free for defenders to use.*
