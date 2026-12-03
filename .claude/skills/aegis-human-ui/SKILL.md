---
name: aegis-human-ui
description: Design, restyle or critique the AegisScan dashboard (the React app in ui/). Use for any change to how the dashboard looks, reads or behaves on screen, including "make the UI better", "make it look human made", polish, layout, colour, type, copy and empty or error states. Works from real screenshots of a real scan, avoids generic AI-dashboard patterns, and keeps the product's honesty rules. Not for backend, scoring or detection changes.
---

# AegisScan human-made UI

The goal is a dashboard that looks like one person with taste and a point of view built it for scanner users, not an average of every dark security dashboard. This skill is a process plus a checklist. It was written from research on 2026-12-04 (sources in `references/SOURCES.md`). No source proves that following rules makes an interface read as human-made, so the person who owns the product is the judge. Never claim "this looks human made" as a result. Report what was changed and what was seen.

## 0. Non-negotiables for this project

These win over any style advice.
- **Never invent data.** No fake metrics, sample counts, logos, testimonials or "trusted by" lines. Empty states say what is true.
- **Severity is colour plus shape.** Keep the shapes (square, triangle, outline). Colour alone never carries meaning. The score status always has a text label.
- **Contrast:** body and small text at least 4.5:1 in both themes, large text 3:1. Check with numbers, not by eye. The OKLCH tokens in `ui/src/styles/tokens.css` are the single source of colour. Add or change tokens there, not as hex values in components.
- **Both themes** (day and night) and the high-contrast rules in `aegis.css` must still work after any change.
- **No new dependency, font service or CDN without the project's vetting** (licence, maintenance, safety). Today `ui/index.html` loads fonts from Google Fonts at run time. For a privacy-minded scanner that is a call to a third party on every page load. Self-hosting under an open font licence is the fix, and it is a dependency decision for the owner.
- **Advisory things stay advisory.** AI triage labels never hide a finding. The suggested-fix area says "Reference (documentation, not a fix)" for a bare link.
- **Do not change scoring, detection or what the API returns** to make a screen look better.
- Don't rely on `npm run` here: the `&` in the project path breaks the npm shims. Run tests with `node --import ./tests/register.mjs --test tests/lib.test.mjs` and build with `node node_modules/vite/bin/vite.js build`, both from `ui/`.

## 1. Process (do the steps in order)

1. **Look first.** Run a real scan and screenshot the result. See `references/screenshot-recipe.md` and `scripts/shots.mjs`. Capture night and day at 1440, 1100 and 760 px, plus the Findings and Evidence tabs. The empty state is not enough: most defects only show with data. Write down what is actually wrong before choosing a style.
2. **Plan on one page, before any code.** State: the direction in one sentence; what the user's job is on this screen; colour roles (base, one accent, status colours, and which of them are allowed to be loud); the type scale and which family does what; density; and the one place the design is allowed to be bold. Everything else stays quiet.
3. **Review the plan against section 2.** Mark each generic choice and replace it, or say why it stays.
4. **Show the owner the plan** when it changes the look (palette, type, layout concept). Small fixes (overflow, copy, states) need no approval.
5. **Build in small steps.** One concern per commit-sized change. Keep the existing token names so nothing else breaks.
6. **Re-screenshot and critique** with section 5. Fix what the screenshot shows, not what the code suggests.
7. **Verify:** UI tests, build, contrast numbers for any new colour, keyboard focus visible, no horizontal overflow at 760 px.
8. **Report** what changed, what was seen, what was not seen (for example a state that could not be triggered), and anything left for the owner. Do not commit unless asked.

## 2. Patterns that read as generated (and what to do instead)

| Pattern | Why it gives it away | Instead |
|---|---|---|
| One hue everywhere: tinted background, accent, "good" colour and text tint all green | Looks like a default theme, and meanings blur | Keep the surface near neutral. One accent. "Good", "warning" and severity keep clearly separate hues. |
| Every severity shouting at once | Nothing leads the eye | Critical and high get colour and weight. Medium, low and info stay quiet. |
| The hero-metric template: big number, small label, chip, ruler, supporting stats | The most common dashboard opening | The score is real primary information, so keep it, but make the layout earn it: one clear reading order, fewer decorations around it, and the sentence that says what to do next as the largest text beside it. |
| Cards and chips for everything | Uniform polish with no hierarchy | Use spacing, alignment and one hairline rule. Chips only for state or filters that act. |
| Tiny uppercase or monospace labels above everything | Template chrome | Plain sentence-case labels. Monospace only for code, paths, ids and numbers that must align. |
| Decorative 3D or glow with no job | The "wow visual" | Keep a visual only if it encodes something the list can't. Offer a plain list as the default path to the same information. |
| Identical rounded corners, shadows and soft grey everywhere | SaaS-kit look | Declare elevation once: a border or a shadow, not both. One radius family, and sharp is fine if it is consistent. |
| Fade-and-slide on every section, hover animation on every card | Generic motion | One authored moment (the scan landing). Motion that answers an action. Respect reduced motion. |
| Polite generic copy ("Something went wrong") | No one wrote it for this product | Name the thing: "Semgrep timed out after 120 s. 3 files were not checked." |
| Only the happy path designed | Looks untested | Design empty, loading, partial, failed and long-text states, and test them. |
| Visible layout bugs: clipped buttons, cut-off chips, truncated paths with no way to read them | Nobody tested a narrow window | Wrap or scroll with a visible cue. Truncated text gets a full-value title or a copy action. |

## 3. Rules for a dense tool like this one

- **Hierarchy first.** At most three levels of emphasis on a screen. Squint: the thing to do next must still stand out.
- **Density is allowed.** This is an operator tool used on a wide screen. Tight rows and small type are fine if the grouping is clear and contrast holds. Generous whitespace belongs around the score, not between every list row.
- **Group by proximity.** Reach for a border or background only when spacing and alignment can't separate things. No divider under every row.
- **Numbers:** tabular figures, one decimal rule everywhere (a score is always 46.6, never 46.60 or 47), units next to values, and right-aligned in columns.
- **Paths and ids:** show the short form (relative to the scan target) by default and the full value on demand. Never repeat a long absolute path on every line.
- **Counts must say what they count.** If two numbers for findings can appear, each is labelled ("2 high and above", "9 findings").
- **Status and severity:** the colour set is small and fixed. A status is a word plus a mark, never colour alone.
- **Type:** one family, or two clearly different. A real scale with a few steps. Line length under about 75 characters for prose. Sentence case.
- **Icons:** one set, one stroke weight, used only where they speed up scanning.
- **Focus and keyboard:** every control reachable, visible focus, a sensible tab order. The tab shown after a scan should be the one the user needs next (findings, not the log).
- **Copy:** active verbs for actions, specific nouns, no filler. Errors say what happened and what to do. Empty states say what is true and offer the next step.
- **Motion:** 100 to 200 ms for state changes, ease-out, opacity or colour. One longer, authored moment at most.

## 4. Where the sources disagree (decisions made here)

- **Pills:** one source bans pill buttons, another cites a pill button on a respected product. Decision: rectangular or small-radius controls by default, a pill only for a compact status chip.
- **Density:** some rules warn against dense dashboards. Those target simple interfaces. This one is a data tool, so density stays.
- **Monospace:** treated as a costume when used for ordinary labels. Kept for paths, code, ids and aligned numbers.
- **Specific numbers** (radii, spacing, sizes) in the sources are rules of thumb by their authors, except one set of tokens measured on a single product page. Use them as starting points and verify on screen.

## 5. Critique questions (answer with the screenshot open)

1. Could an unrelated product use this screen unchanged? If yes, what is specific to a scanner that isn't shown?
2. What does the eye land on first, second, third? Is that the order a user needs?
3. After a scan, what does the user see and what do they have to click to get to the findings?
4. Is any text under 4.5:1, any control without a visible focus, any text clipped at 760 px?
5. Does every number say what it counts?
6. Are error, empty, partial and long-text states shown anywhere, or only imagined?
7. Where is decoration doing a job, and where is it only decoration? Remove one thing.
8. Night and day: does either look like an afterthought?

Write each finding with a severity (blocks use, hurts use, polish) and a proposed fix. Do not bundle.

## 6. Done means

- Screenshots taken before and after, in both themes and at three widths.
- UI tests pass and the build succeeds.
- New colours have measured contrast numbers.
- The report lists what changed, what was not seen, and the questions left for the owner.
