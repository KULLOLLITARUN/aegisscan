# Sources for aegis-human-ui

Research done 2026-12-04. The skill text is our own synthesis. No text was copied from the projects below, and none of them was installed. They were read only, through a web-fetch tool, and treated as untrusted content.

| Source | Licence seen | What was read | What was not read |
|---|---|---|---|
| anthropics/skills, `frontend-design` | Apache-2.0 (LICENSE.txt text read) | the whole SKILL.md | nothing |
| pbakaus/impeccable | Apache-2.0 (README and skill front matter) | README, skill layout, `craft-floor.md`, `critique.md` | LICENSE and NOTICE files, `typeset`, `colorize`, `layout`, `animate`, `clarify`, `audit`, the 62-rule detector list |
| LeoStehlik/no-slop-ui | MIT (README sidebar) | SKILL.md, `banned-patterns.md` | colour palettes, stack recipes, examples |
| rob1-alt/ui-taste | MIT (README sidebar) | README (part), `skills/ui-taste/SKILL.md` | the reference files and the screen library. Its own dashboard guidance is thin. |
| tharidul/anti-slop-frontend-design | not determined | the whole SKILL.md | repo root and licence |

## Things to know about these sources

- They are community opinion. None came with an independent test showing that its rules make an interface read as human-made. One project's marketing claims exactly that, and it is a vendor assertion.
- Star counts differ between pages about the same project, so popularity figures were not used.
- Impeccable can install itself, run a local CLI, and has telemetry on by default (its README says so). We do not install or run it. Installing any of these would need our own vetting first (read every file, pin a commit), the same way as the other skills listed in `.claude/skills/SOURCES.md`.
- Only ui-taste has measured design values, and those are for one landing page of one product. Other numbers in the sources are their authors' rules of thumb.

## Other background read

Search summaries, not full reads: design-critique checklists, writings on developer-tool dashboards, and the Stripe craft talk page (no checklist). Treat them as opinion.
