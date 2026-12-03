# Screenshot recipe: run it for real, then look

Why: an empty or mock state hides most defects. Use real data, every theme, and three widths.

## Steps

1. Build and start the app so it serves real content (dev server or a production build).
2. Get it into a state worth looking at (data loaded, a task finished, a list with long text). If the app needs a button click or a wait to get there, describe that as steps in a small JSON file.
3. Run the script. It drives headless Edge or Chrome through the DevTools protocol and needs Node 22 or newer:

   `node <skill>/scripts/shots.mjs --base http://127.0.0.1:PORT --out <outdir> [--actions steps.json] [--widths 1440,1100,760]`

   Set `BROWSER` to the browser path if it is not at a default location.
4. Read the PNGs. Look before you change anything. Keep the first set as the "before".
5. After the change, run it again into a second folder and compare.
6. When finished, stop the app and make sure no browser is left listening on the debug port (default 9333). A run that was cut off can leave one behind, and the script refuses to start while one is there.

## Writing the steps file

A JSON array run in order. Addresses are joined to `--base`.

```json
[
  {"goto": "/"},
  {"click": {"selector": "button", "text": "Run"}},
  {"waitFor": {"selector": ".status", "textIncludes": ["ready", "failed"], "timeoutS": 300}},
  {"setAttr": {"attr": "data-theme", "value": "night"}},
  {"shot": "night_wide", "width": 1440, "height": 900},
  {"shot": "night_narrow", "width": 760, "height": 1100},
  {"colorScheme": "dark"},
  {"eval": "document.title"}
]
```

Switch a theme with a click when the app toggles it through a button, or with `setAttr` when it reads an attribute on the page root. Use `colorScheme` for apps that follow the system setting.

## What the run also prints

- Requests to other origins. A page that loads fonts, scripts or images from a third party should be a decision, not an accident.
- The fonts that loaded, so you know whether your own fonts are in use or a fallback.

## Limits

- It cannot show a state that needs a failing service, a skipped item or a very long value unless you create that state on purpose.
- A screenshot shows one moment. Animation and replay need a person.
- Headless rendering of fonts can differ a little from a real window.
- A screenshot can stall while the page animates. The script retries each shot up to three times.
