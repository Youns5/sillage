# Architecture

```
file bytes ─▶ extractor (ooxml | pdf | jpeg) ─▶ findings + text blobs
           ─▶ patterns (paths, shares, IPs, secrets) ─▶ merge/dedupe
           ─▶ inference (conventions, timezone, infrastructure) ─▶ score ─▶ render
folder of files ─▶ correlate (shared logins / people / serials) ─▶ pivots
```

| Module (Python) | Web twin | Role |
|---|---|---|
| `model.py` | `js/core.js` | finding kinds, severities, adversary-view explanations |
| `extractors/*.py` | `js/zip.js`, `js/extractors.js` | bounded readers for each format |
| `patterns.py` | `js/patterns.js` | free-text detectors, masking |
| `inference.py`, `analyze.py` | `js/inference.js` | conclusions, scoring, pivots |
| `scrub.py` | `js/scrub.js` | verified cleaning |
| `render.py`, `cli.py` | `js/ui.js`, `app.html` | output |

Keep the two implementations behaviourally aligned: a new detector lands in both.
The web build uses classic `<script>` tags (not ES modules) so it also works from `file://`.
