/*
 * swissnet — Linux DDoS bot with DNS-over-TLS C2 resolution and a remote-shell command.
 * Samples (SHA-256):
 *   x86-64  266fe91a1f1747cd65b57c603f43c3f641ca9cfed2cca342d0569334f1418bf3
 *   aarch64 637dc9b1d0792ccfcedb9f8e7d0aa594f463c918af4b73bfc1d25463a85f6bdc
 * Static detection for the ELF on disk or in memory. The bot's strings are stored in the
 * clear. The lock-file paths are the distinctive part; the browser-style header strings it
 * also carries are too generic to match on alone.
 *
 * Validated 2026-12-05 with YARA 4.5.0: compiles cleanly, matches both samples (all seven
 * strings present in each), matches the running process's memory, and matched nothing else
 * in a store of other captured malware.
 *
 * First build only. This rule does not match the December 2026 build described in the
 * report (section 11): all seven strings are renamed there or moved into the
 * encrypted configuration.
 */
rule swissnet_bot
{
    meta:
        description = "swissnet Linux DDoS bot (.wdt lock paths + process name)"
        reference   = "https://github.com/its-pickle-rickk/Swissnet"
        tlp         = "CLEAR"
    strings:
        $l1 = "/dev/.wdt" ascii
        $l2 = "/var/tmp/.wdt" ascii
        $l3 = "/data/local/tmp/.wdt" ascii
        $l4 = "/mnt/mtd/.wdt" ascii
        $n  = "[net-worker]" ascii
        $o  = "/proc/self/oom_score_adj" ascii
        $h  = "PRI * HTTP/2.0" ascii
    condition:
        uint32(0) == 0x464c457f and
        2 of ($l*) and ( $n or ( $o and $h ) )
}
