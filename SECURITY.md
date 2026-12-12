# Security policy

Sillage parses untrusted files, so parser bugs are security bugs.

**Report privately** through GitHub's "Report a vulnerability" (Security tab) rather than a public issue.
Useful reports: crashes or hangs on crafted input, memory or time blow-ups, any path where a secret
is printed unmasked, any way to make `scrub` write outside its output path.

Design commitments (and tests that enforce them): no network access, no code execution, no
entity-expanding XML parser, archive size/count limits, secrets masked in every output format.
