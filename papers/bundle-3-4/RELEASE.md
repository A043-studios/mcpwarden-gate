# Bundle release — What Holds (3) + Who Says Yes (4)

Papers 3 and 4 ship as **one release**: one journal round, one LinkedIn post, instead of two.
Prepared, **not executed** — nothing pushed, nothing live.

## The gate

Paper 3 (What Holds) is under **coordinated disclosure** — its findings on CaMeL and Progent went
to their maintainers first (see `papers/2026-03-what-holds/DISCLOSURE.md`). The bundle publishes
only once that window has closed. Paper 4 (Who Says Yes) is not gated and is ready on its own, but
the plan is to hold it and ship both together.

## What's in the bundle

| Piece | File | State |
|---|---|---|
| What Holds — journal page | `papers/2026-03-what-holds/blog/what-holds/index.md` | draft, ready |
| Who Says Yes — journal page | `papers/2026-04-who-says-yes/blog/who-says-yes/index.md` | draft, ready |
| Combined LinkedIn post | `papers/bundle-3-4/linkedin-bundle.txt` | draft, ready |
| What Holds — paper PDFs | `papers/2026-03-what-holds/*.pdf` | built |
| Who Says Yes — paper PDFs | `papers/2026-04-who-says-yes/*.pdf` | built |

(The per-paper `blog/linkedin-*.txt` single-paper drafts stay as fallbacks; the bundle uses the
combined post above.)

## Publish steps (when the disclosure window has closed)

1. **Land the code.** Decide where the `paper-2026-03` and `paper-2026-04` reproducible commits
   live (as with Paper 2's tag on `main`); merge `paper-2026-03-wip` and `paper-2026-04-wip`.
2. **Tag** both: `paper-2026-03` and `paper-2026-04` (annotated), push the tags.
3. **Journal, both pages at once.** Drop `blog/what-holds/index.md` and `blog/who-says-yes/
   index.md` into the website repo's `journal/<slug>/index.md` sources, add a hero image +
   webp + OG for each (via `make-assets.mjs`), add both PDFs under `assets/papers/`, run
   `scripts/build.mjs`, open one PR for the pair.
4. **LinkedIn.** Post `linkedin-bundle.txt` once (fill in the real paper URLs).
5. **Roadmap.** Flip README rows 3 and 4 to "Published, tag `paper-2026-03` / `paper-2026-04`."

After this, only one posting round remains: **Paper 5** (the merged derive · test · export ·
evidence paper).
