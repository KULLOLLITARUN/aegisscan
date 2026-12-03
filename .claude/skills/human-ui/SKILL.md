---
name: human-ui
description: Design, restyle or critique a web UI so it reads as made by a person with a point of view, not a generic AI default. Use for requests like "make the UI better", "make it look human made", polish, layout, colour, type, copy, empty and error states, or a design review. Works from real screenshots of the running app, checks a plan against a list of generic patterns, and keeps accessibility and honesty rules. Not for backend, data or business-logic changes. Works in any project; a project-specific skill can add its own rules on top.
---

# Human-made UI

The goal is an interface that looks like one person with taste and a point of view built it for its real users, not an average of every product in its category. This skill is a process plus a checklist. It was written from research on 2026-12-04 (sources in `references/SOURCES.md`). No source proves that following rules makes an interface read as human-made, so the owner of the product is the judge. Never claim "this looks human made" as a result. Report what changed and what was seen.

## 0. Project rules come first

Before any design work, find what the project already decides and follow it:
- its design system, tokens or theme file, and component library (the project's own system wins over any style advice here);
- rules in CLAUDE.md, the README, a contributing guide or a project skill;
- how to run its tests and build.

Rules that apply everywhere and win over style:
- **Never invent data.** No fake metrics, counts, logos, testimonials or "trusted by" lines. Empty states say what is true.
- **Meaning never rides on colour alone.** Pair colour with a shape, icon or word.
- **Contrast** of at least 4.5:1 for body and small text and 3:1 for large text, in every theme. Check with numbers, not by eye.
- **Visible keyboard focus**, a sensible tab order, and reduced motion respected.
- **No new dependency, font service or CDN** without checking licence, maintenance and privacy. A font loaded from a third party on every page view is a request to that party.
- **Do not change business logic, data or behaviour** to make a screen look better. If a screen needs different data, say so and ask.
- Ask before replacing factual copy or adding claims.

## 1. Process (do the steps in order)

1. **Look first.** Run the real app with real data and screenshot it, in each theme and at three widths (wide, middle, narrow). See `references/screenshot-recipe.md` and `scripts/shots.mjs`. The empty state hides most defects. Write down what is actually wrong before choosing a style.
2. **Plan on one page, before any code.** State: the direction in one sentence; the user's job on this screen; colour roles (base, one accent, status colours, and which are allowed to be loud); the type scale and which family does what; density; and the one place the design may be bold. Everything else stays quiet.
3. **Review the plan against section 2.** Mark each generic choice and replace it, or say why it stays.
4. **Show the owner the plan** when it changes the look (palette, type, layout concept). Small fixes (overflow, copy, missing states) need no approval.
5. **Build in small steps.** One concern per change. Keep existing token and class names so nothing else breaks.
6. **Re-screenshot and critique** with section 5. Fix what the picture shows, not what the code suggests.
7. **Verify:** the project's tests and build, contrast numbers for any new colour, visible focus, no horizontal overflow at the narrow width.
8. **Report** what changed, what was seen, what was not seen (for example a state that could not be triggered), and what is left for the owner. Do not commit unless asked.

## 2. Patterns that read as generated (and what to do instead)

| Pattern | Why it gives it away | Instead |
|---|---|---|
| One hue everywhere: tinted background, accent, success colour and text tint all the same family | Looks like a default theme, and meanings blur | Near-neutral surfaces, one accent, and status colours with clearly separate hues. |
| Every status shouting at once | Nothing leads the eye | The urgent states get colour and weight. The rest stays quiet. |
| The hero-metric template: big number, small label, chip, supporting stats, gradient accent | The most common dashboard opening | Use it only if it is the real primary information, and then give it one clear reading order, fewer decorations, and the sentence that says what to do next. |
| Cards and chips for everything | Uniform polish with no hierarchy | Use spacing, alignment and one hairline rule. Chips only for state or filters that act. |
| Tiny uppercase or monospace labels above everything | Template chrome | Plain sentence-case labels. Monospace only for code, paths, ids and numbers that must align. |
| Decorative 3D, glow, gradient text or glass with no job | The "wow" visual | Keep a visual only if it encodes something a list can't. Offer the plain path to the same information. |
| Identical rounded corners and the same soft grey shadow everywhere | SaaS-kit look | Declare elevation once: a border or a shadow, not both. One radius family. |
| Fade-and-slide on every section, hover animation on every card | Generic motion | One authored moment. Motion that answers an action. Respect reduced motion. |
| Polite generic copy ("Something went wrong") | Nobody wrote it for this product | Name the thing: what happened, what it affected, what to do. |
| Only the happy path designed | Looks untested | Design empty, loading, partial, failed and long-text states, and look at them. |
| Visible layout bugs: clipped buttons, cut-off chips, truncated paths with no way to read them | Nobody tested a narrow window | Wrap or scroll with a visible cue. Truncated text gets the full value on hover or a copy action. |
| Section numbers, eyebrows and decorative dividers | Template chrome | Use structure that carries information, or none. |
| Emoji or mixed icon sets standing in for icons | Unconsidered | One icon set, one stroke weight, used only where it speeds scanning. |
| Stock fonts chosen by default | On-distribution | Choose type deliberately: one family, or two that clearly differ, with a real scale. |

## 3. Rules for dense, data-heavy tools

- **Hierarchy first.** At most three levels of emphasis on a screen. Squint: the thing to do next must still stand out.
- **Density is allowed** in operator tools used on wide screens. Tight rows and small type are fine if grouping is clear and contrast holds. Generous whitespace belongs around the key figure, not between every list row.
- **Group by proximity.** Reach for a border or background only when spacing and alignment can't separate things.
- **Numbers:** tabular figures, one decimal rule everywhere, units next to values, right-aligned in columns.
- **Paths and ids:** show the short form by default and the full value on demand. Never repeat a long absolute path on every line.
- **Counts say what they count.** If two numbers for the same thing can appear, each is labelled.
- **Status:** a small fixed colour set, always a word or mark as well as colour.
- **Type:** one family, or two clearly different. A real scale with a few steps. Prose lines under about 75 characters. Sentence case.
- **After an action, show the result.** If a long task finishes, move the user to what they need next, not to the log.
- **Copy:** active verbs for actions, specific nouns, no filler. Errors say what happened and what to do. Empty states say what is true and offer the next step.
- **Motion:** 100 to 200 ms for state changes, ease-out, opacity or colour. One longer authored moment at most.

## 4. Where the sources disagree (decisions made here)

- **Pills:** one source bans pill buttons, another cites a pill button on a respected product. Rectangular or small-radius controls by default, and a pill only for a compact status chip.
- **Density:** some rules warn against dense dashboards. They target simple interfaces. A data tool keeps its density.
- **Monospace:** a costume when used for ordinary labels. Kept for code, paths, ids and aligned numbers.
- **Specific numbers** (radii, spacing, sizes) are rules of thumb from their authors, except one set measured on a single product page. Use them as starting points and check on screen.

## 5. Critique questions (answer with the screenshot open)

1. Could an unrelated product use this screen unchanged? What is specific to this product that isn't shown?
2. What does the eye land on first, second, third? Is that the order the user needs?
3. After the main action finishes, what does the user see and what must they click to get what they came for?
4. Is any text under 4.5:1, any control without visible focus, any text clipped at the narrow width?
5. Does every number say what it counts?
6. Are error, empty, partial and long-text states shown anywhere, or only imagined?
7. Where is decoration doing a job, and where is it only decoration? Remove one thing.
8. Does every theme look finished, or does one look like an afterthought?

Write each finding with a severity (blocks use, hurts use, polish) and a proposed fix. Do not bundle.

## 6. Done means

- Screenshots before and after, in every theme and at three widths.
- The project's tests pass and its build succeeds.
- New colours have measured contrast numbers.
- The report lists what changed, what was not seen, and the questions left for the owner.
