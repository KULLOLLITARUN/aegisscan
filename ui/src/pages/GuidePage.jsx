import { useState } from 'react'
import { useScan } from '../context/ScanContext'

/** Text with `inline code` between backticks. Plain strings only, so nothing here can inject markup. */
function Rich({ text }) {
  return text.split('`').map((part, i) => (i % 2 ? <code key={i} className="ag-mono ag-guide-code">{part}</code> : part))
}

function Cmd({ children }) {
  return <pre className="ag-code ag-guide-cmd">{children}</pre>
}

// The three ways to run AegisScan on Windows. The numbers match the menu in aegisscan.bat.
const STYLES = [
  {
    id: '1',
    name: 'This project',
    command: 'aegisscan.bat local',
    summary: 'Scan the project folder that AegisScan lives in. Nothing leaves your computer.',
    steps: [
      'Double-click `aegisscan.bat` and press 1, or run `aegisscan.bat local` in a terminal.',
      'The first run builds this interface, which needs Node.js 22 or newer. Without Node you get a basic fallback page.',
      'Open `http://localhost:8000` if the browser does not open by itself.',
      'Type the folder to scan into the Scan target box at the top, or leave the dot to scan the project folder.',
    ],
    extras: [
      'Add one more folder for this run: `aegisscan.bat local --allow "D:\\path\\to\\folder"` (repeat `--allow` for more).',
      'Use another port: `aegisscan.bat local 8010`. Rebuild the interface: `aegisscan.bat local --rebuild`.',
    ],
  },
  {
    id: '2',
    name: 'Any folder',
    command: 'aegisscan.bat any',
    summary: 'Scan a project anywhere on this computer. Still local: nothing is shared.',
    steps: [
      'Double-click `aegisscan.bat` and press 2, or run `aegisscan.bat any`.',
      'It stops an older AegisScan on the same port, starts a fresh one with every folder allowed and opens your browser.',
      'Type the full path of the folder in the Scan target box, for example `D:\\code\\my-app`.',
    ],
    extras: [
      'Only this computer can reach it. Do not use this style on a shared or remote machine, because it can read any folder.',
    ],
  },
  {
    id: '3',
    name: 'Share',
    command: 'aegisscan.bat share',
    summary: 'Let other people scan their code on your computer through a free Cloudflare tunnel. No account needed.',
    steps: [
      'One-time setup: download `cloudflared-windows-amd64.exe` from Cloudflare, rename it `cloudflared.exe` and put it in `deploy\\tunnel\\`.',
      'Double-click `aegisscan.bat` and press 3, or run `aegisscan.bat share`.',
      'It prints a public address ending in `trycloudflare.com` and an access token. Send both to people you trust, through a private channel.',
      'Keep the window open. Closing it or pressing Ctrl+C stops the scanner and the tunnel. The address changes every time you start it.',
    ],
    extras: [
      'The token is saved encrypted for your Windows account and reused each time. Replace it with `aegisscan.bat share -NewToken`.',
      'Try it without a tunnel first: `aegisscan.bat share -NoTunnel`.',
      'People you share with pick a folder or paste a public Git link. Their code is deleted after the scan. Limits: 50 MB zipped, 5,000 files, 5 minutes per scan.',
    ],
  },
]

const OPTIONS = [
  ['Static only', 'Built-in tools only (Bandit, Semgrep, Gitleaks, OSV-Scanner and the speed checks). No AI. Fast and fully local.', 'On by default. Use it for a first look.'],
  ['Deep', 'Also asks the AI model (Groq) to review the code, not only the risky parts.', 'When you want a second opinion. Needs a Groq key (More, or `GROQ_API_KEY`).'],
  ['Privacy standard', 'Hides secrets, API keys and passwords before any code goes to the AI.', 'The default.'],
  ['Privacy redact', 'Standard, plus email addresses and IP addresses.', 'Code with personal data in it.'],
  ['Privacy strict', 'Masks every string and keeps the scan fully local: no AI, no patches, no triage.', 'Anything confidential.'],
  ['Generate fix patches (More)', 'Writes a fix for each Medium or higher finding, labelled with where it came from and whether it applies cleanly.', 'When you want a starting point for the fix.'],
  ['AI triage (More)', 'The AI labels each finding likely real, likely false positive or unsure, with a reason. Advice only: it never hides a finding or changes the score.', 'Long lists where you want to sort the noise.'],
]

const PROBLEMS = [
  ['The page does not load', 'AegisScan is not running, or an old copy holds the port. Press 2 in the menu (it restarts the old copy) or start on another port: `aegisscan.bat local 8010`.'],
  ['"This folder is outside the allowed scan roots"', 'Use style 2 (any folder), or add the folder with `aegisscan.bat local --allow "folder"`.'],
  ['A plain fallback page instead of this interface', 'Node.js was not found. Install Node 22 or newer, then run `aegisscan.bat local --rebuild`.'],
  ['A tool shows "Incomplete"', 'That tool timed out or is not installed, so its findings are missing. A clean result then does not prove the code is clean.'],
  ['"That token was not accepted" (style 3)', 'Check for extra spaces. The host can send the token again or create a new one with `-NewToken`.'],
  ['"Too large" or "too many files" (style 3)', 'Pick the project’s own source folder instead of the whole drive.'],
  ['"Could not clone" (style 3)', 'The repository must be public and the link must start with `https://`.'],
  ['`cloudflared.exe was not found` (style 3)', 'Download it from Cloudflare, rename it `cloudflared.exe` and put it in `deploy\\tunnel\\`, or run with `-NoTunnel` to test locally.'],
]

export default function GuidePage() {
  const { hosted } = useScan()
  const [style, setStyle] = useState('1')
  const current = STYLES.find((s) => s.id === style) ?? STYLES[0]

  return (
    <div className="ag-pagebody ag-guide">
      <header className="ag-pagehead">
        <h1>Guide</h1>
        <p className="ag-muted">How to start AegisScan, run a scan and act on what it finds.</p>
        {hosted && (
          <p className="ag-guide-note" role="note">
            You are using a shared link, so the host already started AegisScan. Skip to <a href="#run">Run a scan</a>.
          </p>
        )}
      </header>

      <section className="ag-box ag-guide-sec" aria-labelledby="g-start">
        <h2 id="g-start">1. Start it: pick a style</h2>
        <div className="ag-seg" role="group" aria-label="How to run AegisScan">
          {STYLES.map((s) => (
            <button key={s.id} type="button" aria-pressed={style === s.id} onClick={() => setStyle(s.id)}>
              {s.id} {s.name}
            </button>
          ))}
        </div>
        <p><Rich text={current.summary} /></p>
        <Cmd>{current.command}</Cmd>
        <ol className="ag-guide-list">
          {current.steps.map((t) => <li key={t}><Rich text={t} /></li>)}
        </ol>
        <ul className="ag-guide-list ag-guide-extra">
          {current.extras.map((t) => <li key={t}><Rich text={t} /></li>)}
        </ul>
        <p className="ag-muted">Running <code className="ag-mono ag-guide-code">aegisscan.bat</code> with no word shows this menu: 1 This project, 2 Any folder, 3 Share.</p>
      </section>

      <section className="ag-box ag-guide-sec" id="run" aria-labelledby="g-run">
        <h2 id="g-run">2. Run a scan</h2>
        <ol className="ag-guide-list">
          <li>Set the target. On your own computer, type the folder into <b>Scan target</b>. On a shared link, choose <b>Folder</b> or <b>Git URL</b>.</li>
          <li>Pick options (next section). The defaults are a safe first scan.</li>
          <li>Click <b>Run scan</b>. The timeline fills in as it works, and <b>Cancel scan</b> stops it.</li>
          <li>When the status says <b>Scan ready</b>, read the sentence at the top: it says what to fix first.</li>
          <li>Use <b>Export</b> to save the result: <b>HTML report</b> to share, <b>SARIF</b> for GitHub code scanning, <b>JSON</b> for the full data.</li>
        </ol>
      </section>

      <section className="ag-box ag-guide-sec" aria-labelledby="g-opts">
        <h2 id="g-opts">3. Scan options</h2>
        <dl className="ag-guide-dl">
          {OPTIONS.map(([name, what, when]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd><Rich text={what} /></dd>
              <dd className="ag-muted">Use it: <Rich text={when} /></dd>
            </div>
          ))}
        </dl>
        <p className="ag-muted">More holds the fix-patch, triage and Groq key settings. It shows on your own computer, not on a shared link.</p>
      </section>

      <section className="ag-box ag-guide-sec" aria-labelledby="g-read">
        <h2 id="g-read">4. Read the results</h2>
        <ul className="ag-guide-list">
          <li><b>Security score</b> (0 to 100, higher is safer) counts security findings only. Speed notes and style notes do not lower it. <b>Optimization score</b> counts the speed findings.</li>
          <li><b>Severity</b> runs Critical, High, Medium, Low, Info. It is shown by shape as well as colour. <b>Confidence</b> is how sure the tool is.</li>
          <li><b>Findings</b> (right panel) lists every issue with search, severity filters and sorting. <b>Evidence</b> shows the code, why it was flagged and a suggested fix. <b>Activity</b> is the live log.</li>
          <li>The left menu has <b>Findings</b> and <b>Files</b> as tables, <b>History</b> for earlier scans and <b>Logs</b> for the full log.</li>
          <li>An <b>Incomplete</b> notice means a tool did not finish, so a clean result is not proof.</li>
        </ul>
      </section>

      <section className="ag-box ag-guide-sec" aria-labelledby="g-fix">
        <h2 id="g-fix">5. Fix what it finds</h2>
        <ol className="ag-guide-list">
          <li>Start with Critical and High. Open a finding and read the Evidence.</li>
          <li>Check it is real. Test files and demo code are often flagged on purpose, and AI triage can help you sort them.</li>
          <li>Apply the suggested fix. Read a patch label first: a <i>Generic template</i> is only a starting point, and <i>does not apply cleanly</i> means review it by hand. Run your tests.</li>
          <li>Scan again. A fixed finding disappears.</li>
          <li>Cannot fix it now? Save a baseline so only new findings show up later:</li>
        </ol>
        <Cmd>{'aegisscan . --save-baseline baseline.json\naegisscan . --baseline baseline.json'}</Cmd>
      </section>

      <section className="ag-box ag-guide-sec" aria-labelledby="g-ci">
        <h2 id="g-ci">6. Run it automatically</h2>
        <p>On a pull request, scan only what changed, show findings on the changed lines and fail the build on a High security finding:</p>
        <Cmd>{'aegisscan . --changed-since origin/main --static-only --fail-on security:high --github-annotations'}</Cmd>
        <p>Before each commit, use the pre-commit hook in the README. It runs fully local on the files you changed. Every command-line option is listed in the{' '}
          <a href="https://github.com/KULLOLLITARUN/aegisscan#readme" target="_blank" rel="noopener noreferrer">README</a>.</p>
      </section>

      <section className="ag-box ag-guide-sec" aria-labelledby="g-prob">
        <h2 id="g-prob">7. Problems and fixes</h2>
        <dl className="ag-guide-dl">
          {PROBLEMS.map(([see, fix]) => (
            <div key={see}>
              <dt><Rich text={see} /></dt>
              <dd><Rich text={fix} /></dd>
            </div>
          ))}
        </dl>
      </section>
    </div>
  )
}
