# Threat model

## The adversary Sillage imitates
A patient, passive stranger with a copy of a file you published or sent (website, press kit, e-mail
attachment, support ticket, bug report). No access to your systems. Free time. Public sources.
Their goal at this stage is **reconnaissance**: names, accounts, tooling, layout, places, rhythm.

## What leaks, and why it matters
| Layer | Examples | Typical use by the adversary |
|---|---|---|
| Identity | author, last editor, reviewers, camera owner | pretexting, impersonation, profile pivoting |
| Accounts | `C:\Users\<login>\`, `/home/<login>/` | login convention -> account guessing |
| Infrastructure | UNC shares, `*.internal`, RFC 1918 addresses | internal map without touching the network |
| Tooling | Office build, PDF producer, firmware version | lure format, version-specific research |
| Place and time | EXIF GPS, clock offsets, edit timeline | location, office separation, routine |
| Linkability | device serials, repeated names across files | tying "anonymous" documents to one source |
| History | tracked changes, incremental PDF saves | recovery of deleted or earlier content |

## Design choices that follow
1. **Conclusions, not fields.** One field is trivia; the *inference* layer combines them
   (a login that matches `first initial + last name` generalises to every colleague).
2. **Pivots across files.** Linkability is the OSINT multiplier, so a folder scan reports shared identifiers.
3. **Safe by construction.** No XML entity expansion (regex extraction), zip member/size limits,
   hand-written bounded readers for EXIF and PDF strings, no network, no execution.
4. **Secrets never leave the extractor unmasked.**
5. **Honest scrubbing.** `scrub` removes what it can *verify*, re-scans its own output, and lists what remains.
   PDFs are refused: incremental updates make in-place cleaning unreliable.

## Out of scope / known limits
- Content inside compressed PDF object streams and embedded files is not inspected.
- Pixels, faces, backgrounds, reflections and writing style are not analysed.
- Legacy binary formats (.doc, .xls, .ppt) are not supported.
- Absence of findings is not proof of absence: it means *these* parsers found nothing.
