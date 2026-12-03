# Screenshot recipe: scan for real, then look

Why: the empty state hides most defects. Use a real scan, in both themes, at three widths.

## Steps

1. Build the UI: from `ui/`, `node node_modules/vite/bin/vite.js build`. Output goes to `scanner/server/dist` (not committed).
2. Pick a small scan target that has findings (a few files). Do not scan anything you do not own.
3. Start the dashboard server on a spare port from that folder, in the background:
   `python <repo>/main.py --server --port 8801` (run with the target folder as the working directory, or set the path in the UI).
4. Run the capture script. It drives headless Edge through the DevTools protocol, so it needs Node 22 or newer (built-in WebSocket) and Edge or Chrome:
   `node .claude/skills/aegis-human-ui/scripts/shots.mjs <outdir> [port=8801]`
   Set `EDGE` to the browser path if it is not the default Windows location.
5. Read the PNGs in `<outdir>`. Look before you change anything.
6. Stop the server and the browser when done (check that nothing listens on the ports) and delete the temporary profile folder.

## What the script captures

- `night_1440`, `night_1100`, `night_760`, `day_1440`, `day_1100`, `day_760` (the Scan page after a finished scan)
- `findings` (the Findings tab) and `evidence` (after opening the first finding)

## Limits

- It cannot show states that need a failing tool, a skipped file or a very long path. Create those on purpose (a target with a binary or unsupported file, a long folder name) when the change touches them.
- A screenshot shows a moment. Replay and animation need a second look by a person.
- Headless Edge may render fonts differently from the user's browser, so judge type by feel only after checking on a real window.
