# coraza-spoa changelog

Rule-id and behaviour changes in this image that a deployment may need to act
on. Newest first.

## 2026-12-09: mpguard switch `tx.whp_mpguard` (rules 209646-209650)

- The multipart raw-body pre-check added in PR #36 (rules 209646-209649) is
  now **off by default**. It is turned on by a phase-1
  `setvar:tx.whp_mpguard=<n>`:
  - `1`: new rule **209650** denies when `SecRuleEngine On`, logs only in
    `DetectionOnly`.
  - `2`: 209646-209649 deny in every engine mode (`ctl:ruleEngine=On` on
    the last chain link), the PR #36 behaviour. WHP sets this.
- When off, mpguard does not copy or scan the body at all.
- **Non-WHP deployments:** no action needed; behaviour is the same as
  before PR #36. To opt in, see README "Multipart raw-body pre-check".
  Note the denied shapes (all-LF bodies, no closing delimiter, non-identity
  Content-Transfer-Encoding, 4 KB+ part header lines) are PHP parser
  differentials; a non-PHP backend may not need them blocked.
- WHP: must render `tx.whp_mpguard=2` and keep 209630-209650 in its
  emergency keep / protected lists. **Rollout order: the WHP release that
  renders the switch first, then this image.** This image under an older WHP
  silently turns 209646-209649 off; an older image ignores the switch.

## 2026-12-09: mpguard raw-body multipart pre-check (PR #36)

- Rules 209646-209649, fed by `mpguard/` compiled into the binary: data
  after the closing boundary, non-canonical / bare-LF delimiter lines,
  non-identity Content-Transfer-Encoding or 4 KB+ header/preamble lines,
  no closing boundary in a body stamped complete.
