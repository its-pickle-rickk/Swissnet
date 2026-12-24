# Changes to the swissnet report

[Back to the report](./)

- **Revision 5 (2026-12-24).**
  - *Withdrawn:* the statement that this bot descends from Mirai. Revisions 1 to 4 said it kept two pieces
    that "descend from Mirai", a SYN scanner and a routine that kills rival bots, and called it "a descendant
    and not a variant". The two routines resemble Mirai's in structure, as they resemble many IoT bots'. That
    is not evidence of shared code, and I have none.
  - *Withdrawn:* the sentence that this conclusion came "from a function-by-function comparison against
    Mirai's leaked source". I can find no record that the comparison was made. This revision checks four of
    Mirai's mechanisms against its published source and says which.
  - *Removed:* "custom" from the summary. The report now says what the bot was compared with: four of
    Mirai's mechanisms, and the published analysis of Ngioweb.
  - *Corrected:* the first control server was last seen up in third-party scan data on 4 December, not
    5 December, and its domain still resolved on 23 December; revision 4 said it was last seen resolving on
    24 November.
  - *Confirmed:* `4.4.8.8` was a typo for `8.8.4.4`. The December build has the correct address.
  - *Added:* a second build seen in December, its control name and indicators; that the published YARA and
    JA3 rules do not match it, with its own JA3.
  - *Added:* how the first build's control server treated my client in mid-November (section 12).
- **Revision 4 (2026-12-05).** A second lab run settled the certificate question by observation: with a
  cipher the bot can perform, it completed the handshake against a self-signed certificate, so it does not
  validate. Added the observed DNS query, the first C2 message with its timing and a capture of it, and
  corrected the meaning of the length field. The framing hunt rule was revised to match and now fires on the
  real message.
- **Revision 3 (2026-12-05).** Withdrew revision 2's certificate "correction". The connection reset seen in
  the lab is explained by the stand-in resolver choosing a cipher the bot cannot perform, not by a
  certificate check, so the question is open again and the report says so. Recorded that the JA3 rule fires.
- **Revision 2 (2026-12-05).** Added results from an isolated lab run: the DoT client's TLS fingerprint and
  behaviour, a published capture, host observations, and rule tests against real traffic. **Corrected:**
  revision 1 said the bot does not validate the resolver's certificate; in the lab it rejected a self-signed
  one. Revision 1 also listed four lock files; only the first usable one is created.
- **Revision 1 (2026-12-05).** Initial publication.
