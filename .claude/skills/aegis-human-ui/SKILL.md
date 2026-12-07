---
name: aegis-human-ui
description: AegisScan-specific rules for changing the dashboard in ui/ (the React app). Use together with the human-ui skill for any change to how the dashboard looks, reads or behaves on screen, including "make the UI better", polish, layout, colour, type, copy and empty or error states. Adds this project's honesty rules, token and test commands, and a ready screenshot recipe for a real scan. Not for backend, scoring or detection changes.
---

# AegisScan dashboard rules

**First follow the `human-ui` skill** (`.claude/skills/human-ui/SKILL.md`, or the user-level copy). It holds the process, the list of generic patterns to avoid, the rules for dense tools and the critique questions. This file adds only what is specific to AegisScan.

## 1. Non-negotiables for this project

These win over any style advice.
- **Never invent data.** No fake metrics, sample counts or logos. Empty states say what is true.
- **Severity is colour plus shape.** Keep the shapes (square, triangle, outline). The score status always has a text label.
- **Colour comes from `ui/src/styles/tokens.css`**, defined in OKLCH, for the `day` and `night` themes. Change or add tokens there, not as hex values in components. Measure contrast for any new colour: at least 4.5:1 for text on every surface, in both themes. The high-contrast rules in `aegis.css` must still work.
- **Privacy:** the dashboard makes no request to another origin. Fonts are self-hosted (`ui/src/assets/fonts`, `ui/src/styles/fonts.css`, SIL Open Font Licence texts beside the files), and the server's Content-Security-Policy allows only its own origin. Do not add a CDN, font service or analytics. The screenshot run prints any request to another origin; the list must stay empty.
- **No new dependency** without the project's vetting (licence, maintenance, safety). Open source only, from a vetted source.
- **Advisory things stay advisory.** AI triage labels never hide a finding or change a score. A suggested fix that is only a link is shown as "Reference (documentation, not a fix)".
- **Do not change scoring, detection, or what the API returns** to make a screen look better.
- **Static mode stays the default;** the UI must not imply code was sent to an LLM when it was not.

## 2. Commands

The `&` in the project path breaks the npm shims, so do not use `npm run`. From `ui/`:
- UI tests: `node --import ./tests/register.mjs --test tests/lib.test.mjs`
- Build: `node node_modules/vite/bin/vite.js build` (writes `scanner/server/dist`, which is not committed)
- Server tests touching the page headers: `python -m pytest tests/test_security_headers.py -q`

## 3. Screenshots of a real scan

Follow the recipe in `human-ui/references/screenshot-recipe.md`, with these specifics:
1. Build the UI (above).
2. Start the server on a spare port: `python main.py --server --port 8801` (the working directory decides the default scan target, so run it from a small folder that has a few files with findings, or use the saved target). Do not scan anything you do not own.
3. Run: `node .claude/skills/human-ui/scripts/shots.mjs --base http://127.0.0.1:8801 --out <outdir> --actions .claude/skills/aegis-human-ui/scripts/aegis-actions.json`

It clicks "Run scan", waits for the result, then captures `night` and `day` at 1440, 1100 and 760 px, plus the Findings, Evidence and Activity tabs. Take a first set before changing anything and a second set after.
4. Stop the server and check nothing is still listening on 8801 or 9333.

## 4. Facts about the current UI (checked on screenshots, 2026-12-04)

- The dashboard has a Scan page (score, verdict, 3D floor with pins, replay timeline) and an inspector with Findings, Evidence and Activity tabs. After a scan finishes, the Findings tab opens.
- The rail badge on Findings counts critical and high findings. The tab count counts all findings. Only the badge has a hover label.
- Fonts: Rethink Sans for text and Spline Sans Mono for code, paths and aligned numbers.
- Pins on the 3D floor encode severity by shape and colour, and the replay shows the scan unfolding. Both are real product thinking and are not decoration.
- The tabs are `Findings`, `Evidence` and `Activity`. A finding row has the class `ag-qrow`. The status text has the class `ag-status`. The theme buttons are in `.ag-seg`. Keep these names stable, or update `scripts/aegis-actions.json` with them.

## 5. Direction chosen for the restyle (agreed plan, 2026-12-04)

- Neutral surfaces: graphite for night, warm paper for day.
- Colour reserved for meaning: severity and status. Critical and high are loud, medium and low are quiet. The primary action is ink on a neutral surface.
- The verdict sentence leads the score area, and the score supports it.
- Plain sentence-case labels. Monospace only for paths, code, ids and aligned numbers.
- The restyle goes in stages, with before and after screenshots, and stops for the owner's look between stages.
