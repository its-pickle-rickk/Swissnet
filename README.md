# swissnet — a Linux DDoS bot that hides its C2 behind DNS-over-TLS and carries a remote shell

*[@its_pickle_rickk](https://infosec.exchange/@its_pickle_rickk) · Phoenix A honeypot project · captured
2026-11-17 · published 2026-12-05 · revision 3 (2026-12-05), see [Revision history](#revision-history)*

*A malware field note. A Linux DDoS bot that resolves its C2 over DNS-over-TLS, hides that C2 behind a
non-standard ChaCha20-Poly1305 config, and carries a `/bin/sh` remote-shell command behind the flood
commands. Neither VirusTotal nor MalwareBazaar knew the file when it reached my honeypot. I reverse-engineered
it statically, then confirmed its start-up behaviour in an isolated lab.*

---

## TL;DR

**swissnet** is a custom Linux DDoS bot that I could find no public write-up of. It keeps two pieces that
descend from Mirai, a SYN scanner and a routine that kills rival bots, and replaces everything else: the C2
protocol, the config protection, the name resolution and the whole flood capability. It is not a stock Mirai
reskin and not a pure L7 tool. Three things make it worth writing up:

1. **It resolves its C2 entirely over DNS-over-TLS (DoT).** The C2 domain never appears in a cleartext DNS
   query — the bot talks TLS on `:853` to a rotating set of public resolvers, with **no cleartext fallback**. Passive DNS and most network monitoring never see the name.
2. **It hides the C2 domain in the binary behind a bespoke ChaCha20-Poly1305** that is subtly *non-standard*
   (the keystream is consumed from offset 0 for **both** the Poly1305 key and the plaintext, so stock
   ChaCha20-Poly1305 libraries never match). I broke it without re-implementing the cipher — see
   **"The reusable idea"** below.
3. **It is not just a flooder.** Behind the eight flood commands sits `0x19` = `fork()` + `/bin/sh -c <cmd>`
   with output streamed back: a general remote shell. Together with the DoT resolution, the encrypted config
   and channel, and the browser-like L7 traffic, that is more engineering than a flooder needs. It is an
   access tool as well as a DDoS bot.

**Detection.** Caught through an exposed-Docker (`:2375`) decoy on 2026-11-17. MalwareBazaar had no entry for
either build when I looked it up minutes after capture, and I was its first submitter; VirusTotal first saw
the files minutes after that. The readings I have on record since: **4 of 72** engines for the x86-64 build
(2026-11-29) and **19 of 72** for the aarch64 build (2026-12-01), both under generic Mirai/DDoS labels.

**Method.** Mostly static analysis. I also ran the x86-64 build once in an isolated lab VM with no route to
the internet, to watch its start-up and name-resolution behaviour; it was never sent a command. A few
details of the live protocol (the server's registration reply and its keepalive) come from a brief connection
to the C2 from a disposable host, which I do not describe further here. Claims below are marked *(lab)* where
observed in that run and *(code)* where read from the binary.

---

## 1. Identification & build

- musl-static, stripped **x86-64** ELF; an **aarch64** sibling was recovered too (same markers). Multi-arch,
  named per-architecture `<arch>sr` (e.g. `x86sr`, `a64sr`) by the loader.
- Strings are in the clear (not packed) — which is how the protocol and persistence fell out quickly once
  the config crypto was solved.
- No embedded credential or exploit table and no auto-run scanner → **loader-delivered, not a self-spreading
  worm**. The scanner it inherits from Mirai is **operator-gated** (only launched by a flood opcode), not
  fired on startup.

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
  binary. If so, it is the author's typo, and a connection to `4.4.8.8:853` is something no ordinary client
  makes.
- **Its TLS client is distinctive and constant.** Every handshake was identical: TLS 1.3 only, no server
  name, three cipher suites with ChaCha20-Poly1305 first, x25519 only, and an ALPN value of `http/1.1`, which
  is not what DNS-over-TLS clients send. JA3 `2163b8136369ca58fec40c0fd708e6ef`, JA4
  `t13i0306h1_55b375c5d22e_9d121e259885`. I did not identify which TLS implementation it is. *(lab)*
- **No cleartext fallback and no hardcoded address.** When DoT failed in the lab, the bot never resolved its
  C2 and never made a connection to port 443 at all. Blocking outbound DoT from servers disarms it. *(lab)*
- **It offers more than it can do.** Its ClientHello lists three cipher suites, but the binary appears to
  contain only one of them: I find the ChaCha20 and x25519 constants and no trace of AES. When my stand-in
  resolver chose AES-256-GCM, the bot reset the connection straight after the server's reply, every time.
  *(lab, code)*
- **Certificates: open, and I got this wrong once already.** From the code I concluded that the bot does not
  validate the resolver's certificate: there is no trust list, no embedded certificate and no reference to a
  system certificate store in the binary. Revision 2 of this report then read the lab resets as the bot
  rejecting my self-signed certificate. That was premature. A client that cannot decrypt the server's reply
  resets in exactly that way, so the resets are explained by the cipher mismatch above without any
  certificate check. I have no observation either way yet; a run with the stand-in forced to the bot's own
  cipher would settle it. Until then, the code reading stands: probably not validated. *(code)*
- The DNS query itself, which the code shows carrying a fixed transaction ID `0x1234`, was never observed,
  because the bot never got that far. That ID sits inside the encrypted session in any case, so a passive
  network sensor cannot see it. *(code)*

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
- The 32-byte key is embedded **directly in `.rodata`** and used as-is (no KDF — a red herring I chased
  briefly). *(I document the key's role and location and do not publish the key value.)*

**Frame format** (both directions): `[2-byte big-endian length][12-byte nonce][ciphertext][16-byte tag]`.
The beacon plaintext is a simple space-delimited host profile (`arch host flag mem mem cpus`). The C2
answers with a short registration ack echoing the bot's own external IP, then periodic keepalive pings.

## 5. The reusable idea — the emulation-oracle trick

Rather than re-derive or re-implement the odd cipher by hand, I **ran the sample's own crypto functions
inside a CPU emulator** ([Unicorn Engine](https://www.unicorn-engine.org/)) as pure oracles: feed in
key + ciphertext, let the sample's *own* code produce the plaintext, read it back out. The Poly1305 tag
verified on the first try, which confirmed the whole scheme was right.

This is the genuinely portable lesson: **for any malware with emulatable, self-contained crypto routines,
you don't need to port or out-think the algorithm — you can borrow the binary's own implementation as an
oracle.** No detonation, no network, no risk of the sample doing anything but arithmetic in a sandbox. The
same trick later cracked an unrelated family's length-seeded RC4.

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
- The `.wdt` file it creates is a **`flock` single-instance lock**, *not* a watchdog (an easy misread —
  I made it first and corrected it). This replaces Mirai's lock, which binds a local port. The code lists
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
| **C2** | `swissnet711911[.]top` → `195.178.110[.]90`, **TCP 443 (raw, not TLS)**. Domain last seen resolving 2026-11-24; host still up on 2026-12-05 according to third-party scan data. I have not contacted it since November. |
| **Delivery** | Exposed Docker API (`:2375`): container `exec` + `chroot /host`, from `77.239.124[.]252`. Loader `77.239.124[.]124:8085`, paths `/x86sr` and `/a64sr` (retired by 2026-11-24). `argv[1]` = beacon tag. |
| **DoT resolution** | Outbound TLS 1.3 on **:853** to `9.9.9.9`, `1.1.1.1`, `8.8.8.8` and `4.4.8.8`, in that order, about once a second while unanswered; no server name; ALPN `http/1.1`; no cleartext-DNS fallback |
| **DoT client fingerprint** | JA3 `2163b8136369ca58fec40c0fd708e6ef` · JA4 `t13i0306h1_55b375c5d22e_9d121e259885` |
| **C2 framing** | `[2-byte length][12-byte nonce][ciphertext][16-byte tag]`; the first byte the bot sends on :443 is `0x00`, where TLS would send `0x16`. Non-standard ChaCha20-Poly1305 (keystream offset 0 for both the Poly1305 key and the data). |
| **Host — files/proc** | lock file `/dev/.wdt` (fallbacks from code: `/var/tmp/`, `/data/local/tmp/`, `/mnt/mtd/`); process and command line **`[net-worker]`**, parent PID 1; `oom_score_adj=-1000`; an open `/dev/ptmx` pair at start-up |
| **L7 flood traffic** | Chrome client-hint + `Sec-Fetch-*` header set with a ~9-entry User-Agent pool; `PRI * HTTP/2.0` preface; raw-socket floods with spoofed sources |
| **Samples (SHA-256)** | `x86sr` `266fe91a1f1747cd65b57c603f43c3f641ca9cfed2cca342d0569334f1418bf3` · `a64sr` `637dc9b1d0792ccfcedb9f8e7d0aa594f463c918af4b73bfc1d25463a85f6bdc` (both on MalwareBazaar) |

When I checked on 2026-12-05, none of the C2 or loader addresses appeared on ThreatFox or URLhaus.

## 9. Detection

Rule files are in [`detection/`](detection/).

- **YARA** ([`detection/swissnet.yar`](detection/swissnet.yar)): matches the ELF on its `.wdt` lock paths
  together with the `[net-worker]` process name. It compiles cleanly (YARA 4.5.0), matches both builds on
  disk, matches the running process's memory, and matched nothing else in my store of other captured malware.
- **Suricata** ([`detection/swissnet.rules`](detection/swissnet.rules)): the DoT client's JA3 on port 853;
  DoT to `4.4.8.8`; the C2 domain and address; and a hunt rule for the C2 framing on port 443.
- **Capture** ([`detection/swissnet_dot_clienthello.pcap`](detection/swissnet_dot_clienthello.pcap)): one DoT
  connection attempt to `4.4.8.8:853` from the lab, reduced to the TCP handshake, the bot's ClientHello and
  its reset. Source address, MAC addresses and timestamps are neutralised, the random fields in the
  ClientHello are zeroed, and TCP checksums are zeroed, so replay it with checksum validation off
  (`-k none`). It reproduces the JA3 and JA4 above.

**The best hunting signals**, none of which needs a sample or is cleared by a reboot:

1. **A server making DNS-over-TLS connections** on port 853, repeatedly and to all four resolvers in turn,
   above all to `4.4.8.8`. Servers rarely speak DoT, and nothing legitimate targets that fourth address.
2. **The DoT client's fingerprint**: the JA3/JA4 above, or more simply a TLS 1.3 ClientHello to port 853 with
   no server name and ALPN `http/1.1`.
3. **A non-TLS byte stream on TCP 443.** By the code, the C2 link uses port 443 without speaking TLS: the
   first client byte is `0x00`, not a TLS record header.
4. **A process named `[net-worker]`** that is not a kernel thread (it has an executable and open sockets),
   holding a lock on `/dev/.wdt`.

**What has been tested.** All rules load in Suricata 7.0.3. The `4.4.8.8` rule fired on real lab traffic and
on the published capture. The framing hunt rule fired on hand-built packets of the right shape and stayed
silent on a TLS ClientHello and on a mismatched length, but it has not been seen on real traffic, because
the bot never reached its C2 in the lab. The C2 domain and address rules are untested for the same reason.
The JA3 rule fires on both the full lab capture and the published one; it needs JA3 fingerprinting enabled
in `suricata.yaml`.

## 10. Confidence & caveats

- **Confirmed in the lab:** the DoT resolver rotation including `4.4.8.8`; the TLS client's fingerprint; the
  absence of any fallback when DoT fails; the process name, lock file and `oom_score_adj`; the absence of
  persistence.
- **From static analysis of the x86-64 build:** the config-crypto break (the authentication tag verified);
  the command set including the `0x19` remote shell and the operator-gated scanner; the C2 framing; and the
  "bypass = realism, not challenge-solving" finding.
- **The Mirai relationship**, from a function-by-function comparison against Mirai's leaked source. Shared in
  structure: the raw SYN scanner (xorshift random targets, an exclusion table, hand-built SYN packets) and the
  rival-killing technique (walk `/proc`, kill other copies). Not shared: the flood routines, the C2 protocol,
  the config protection (Mirai's XOR string table is absent), name resolution, the single-instance lock, and
  the process-name handling. That is why I call it a descendant and not a variant.
- **Not done or not known:** whether the bot checks the resolver's certificate at all (the code suggests
  not; not yet observed either way); the DNS query and the
  first C2 message were not observed in the lab; no command was ever sent to the bot, so the floods, the
  shell and the scanner are described from code; the exact method label for each of the five L3/L4 workers
  was not individually decoded; the aarch64 sibling is confirmed by shared markers and by the YARA rule, not
  independently decompiled or run; which TLS implementation the DoT client uses.
- **Naming & attribution:** "swissnet" is a **behavioural** label from its C2 string — **not** a vendor family
  name and **not** an actor attribution. No author, handle, or nationality is claimed. Hosting-range and
  shared-public-crypto-tooling overlaps with other families are noted as *infrastructure/tooling*
  coincidences, not identity.

## Revision history

- **Revision 3 (2026-12-05).** Withdrew revision 2's certificate "correction". The connection reset seen in
  the lab is explained by the stand-in resolver choosing a cipher the bot cannot perform, not by a
  certificate check, so the question is open again and the report says so. Recorded that the JA3 rule fires.
- **Revision 2 (2026-12-05).** Added results from an isolated lab run: the DoT client's TLS fingerprint and
  behaviour, a published capture, host observations, and rule tests against real traffic. **Corrected:**
  revision 1 said the bot does not validate the resolver's certificate; in the lab it rejected a self-signed
  one. Revision 1 also listed four lock files; only the first usable one is created.
- **Revision 1 (2026-12-05).** Initial publication.

---

*Analysed from a single honeypot capture: static analysis, plus one contained lab run in which the sample
was never sent a command. One vantage point — a snapshot, not a census. Detection content is free for
defenders to use. No malware binaries are distributed in this repository.*
