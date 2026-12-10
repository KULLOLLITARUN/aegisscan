# Dashboard plan: fix-first view and Files map (draft for approval)

Drafted 2026-12-10 on `reduce-weaknesses`. **Status 2026-12-10: steps 0 to 3 are done on `ui-fix-first`** (see the end of this file). Step 4 (small CSS motion) was skipped by the owner. Based on the plan approved on 2026-12-05 and a read of `ui/src` (no
screenshots yet; step 0 takes them). Nothing is built. Project rules for the dashboard are in
`.claude/skills/aegis-human-ui/SKILL.md`: no invented data, severity is colour plus shape, no request to another
origin, no new dependency without vetting, no change to scoring, detection or API output for looks.

## What already exists (read from the code)

- A verdict sentence leads the score area ("2 critical and 3 high issues need fixing first") and a `startHint`
  ("Start with X in file") exist in `ui/src/lib/verdict.js`, drawn by `components/canvas/Verdict.jsx`.
- The inspector's Findings tab is a queue sorted by severity, then confidence (`FindingsQueue.jsx`), with filters,
  down-weighted and triaged toggles, audit-note badges (`NoteBadges`, `isDownweighted`) and the "Copy fix prompt" button
  (`Evidence.jsx`).
- The Scan page has a 3D-looking floor with pins (CSS transforms, no WebGL, no three.js; `ScanCanvas.jsx`,
  `lib/scene.js`) and a replay timeline.
- The Files page is a file list plus a findings table (`FilesPage.jsx`). No 3D there.
- The only runtime dependencies are react, react-dom, react-router-dom and fflate. Fonts are self-hosted.

So part 1 of the approved plan is about half built. The gap is a **fix-first list** where the user lands: the verdict
names the single starting point, but the top findings with file, line, why and how to fix are one click away in a
docked panel.

## Step 0: before any change

Run the screenshot recipe on a real scan of a folder we own and keep the "before" set. Needs a small folder with a
few findings (the repository's own test fixtures, not third-party code).

## Step 1: fix-first block (no new dependency)

On the Scan page, under the verdict: the top five findings to fix, each with the plain weakness name, `file:line`,
one sentence why (from the finding's own explanation), the fix direction (our one-line mitigation, the same text
the fix prompt uses) and a "Copy fix prompt" button. Rules:

- The order is the queue's order (severity, then confidence). No new scoring and no new ranking idea.
- Audit notes (presence-only findings) sit below claimed vulnerabilities and look quieter, with the existing
  "audit note" wording, so a presence-only rule never leads the list.
- Triaged and down-weighted findings are not in the top five. Advisory triage labels never hide a finding: they
  stay in the queue behind the existing toggles.
- Empty states say what is true (no findings, no files analysed, scan failed).
- The one-line fix direction needs the API to carry it, or the UI to repeat `_CWE_HINT`. Preferred: ask the server
  for it through the existing `POST /api/fix-prompt` route's builder. That is an addition to what the API returns,
  so it needs your yes (see decisions).

## Step 2: vet the 3D libraries

Before installing anything, report on three, `@react-three/fiber`, `@react-three/drei` (and their dependency
trees), the install scripts, licences, maintainers, size, and one Poly Haven 1k HDRI (CC0, self-hosted so the
Content-Security-Policy stays own-origin only). Theatre.js stays out (as agreed). Output: a vetting record in
`docs/`, like the Opengrep one. No install until you read it.

## Step 3: Files "code city" view

An optional view on the Files page, lazy-loaded, list view stays the default.

- One building per file that has findings. Colour and shape follow severity (the existing shapes still appear on
  the legend and in the list). Height is the number of findings, not a made-up size.
- **Data limit:** the API carries no per-file line count for clean files (`scene.js` says so). The first version
  shows only files with findings, with the count of clean analysed files as text, like today. Showing clean files
  as grey buildings needs the file list in the result, which is an API addition.
- Click a building: open that file's findings (the same dialog the list uses).
- Fallbacks: no WebGL, or `prefers-reduced-motion`, shows the list view with a note. A keyboard path and a text
  alternative for every building (the list) stay. Motion is slow, small and stops for reduce-motion.
- No request to another origin. The HDRI is bundled.

## Step 4: small CSS motion

Short, purposeful motion only (a finding row entering, the replay sweep that exists). It respects reduce-motion.

## Process

A separate branch for the UI work. After each step: screenshots (night and day at 1440, 1100 and 760 px),
UI tests (`node --import ./tests/register.mjs --test tests/lib.test.mjs`), the build, and a stop for your look.

## Decisions for the owner

1. Is "top five to fix first" on the Scan page the right shape, or do you want it as a separate Dashboard page?
2. May the server add the fix direction line to what the findings return (an addition, no change to scores)?
3. Code city: files with findings only for now, or do you want clean files too (needs the API addition)?
4. Is testing finished enough to start? (The LLM held-out check is planned for next week.)

## What was built (2026-12-10, branch `ui-fix-first`)

Decisions taken: the block goes on the Scan page (in the inspector's Findings tab, not under the verdict: the score
block floats over the 3D floor and the legend, with no room for five items); the server adds the fix direction; the
map shows files with findings only; start now.

- **Step 0:** before and after screenshots of a real scan of `examples/benchmark_corpus` (11 files, 43 findings).
- **Step 1:** "Fix these first" (`ui/src/components/findings/FixFirst.jsx`, `ui/src/lib/fixfirst.js`), the table served
  by `GET /api/fix-hints`, and the "Start with" line following the same order. The server change adds an endpoint
  only; findings and scores are unchanged.
- **Step 2:** `docs/UI_3D_VETTING.md`. The owner chose option A: `three` and `@react-three/fiber` only, no drei, no
  HDRI, exact versions, install scripts off (`ui/.npmrc`).
- **Step 3:** the Files map (`ui/src/components/files/CodeCity.jsx`, `ui/src/lib/city.js`). Files with findings only;
  height is the finding count; list stays the default; lazy-loaded; WebGL check and error fallback.
- **Not tested by hand:** hover, click and drag on the map (the screenshot tool cannot send mouse input to a canvas).
  The map has no keyboard control; the list is the keyboard path and the page says so.
- **Skipped by the owner:** Step 4 (CSS motion).
- **Not done:** showing clean files on the map needs the file list in the API.

