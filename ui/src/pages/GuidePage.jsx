import { useEffect, useRef, useState } from 'react'
import { useScan } from '../context/ScanContext'

/** Text with `inline code` between backticks. Plain strings only, so nothing here can inject markup. */
function Rich({ text }) {
  return text.split('`').map((part, i) => (i % 2 ? <code key={i} className="ag-mono ag-guide-code">{part}</code> : part))
}

function Cmd({ children }) {
  return <pre className="ag-code ag-guide-cmd">{children}</pre>
}

/** **bold** inside a line, then `code` inside each piece. */
function Bold({ text }) {
  return text.split('**').map((part, i) => (i % 2 ? <b key={i}><Rich text={part} /></b> : <Rich key={i} text={part} />))
}

const List = ({ items, ordered = false }) => {
  const Tag = ordered ? 'ol' : 'ul'
  return <Tag className="ag-guide-list">{items.map((t) => <li key={t}><Bold text={t} /></li>)}</Tag>
}

function Defs({ rows }) {
  return (
    <dl className="ag-guide-dl">
      {rows.map(([name, ...rest]) => (
        <div key={name}>
          <dt><Rich text={name} /></dt>
          {rest.map((t, i) => <dd key={t} className={i ? 'ag-muted' : undefined}><Rich text={t} /></dd>)}
        </div>
      ))}
    </dl>
  )
}

// The three ways to run AegisScan on Windows. The numbers match the menu in aegisscan.bat.
const STYLES = [
  {
    id: '1',
    name: 'This project',
    command: 'aegisscan.bat local',
    summary: 'Scan the project folder that AegisScan lives in. Nothing leaves your computer.',
    start: [
      'Double-click `aegisscan.bat` and press 1, or run `aegisscan.bat local` in a terminal.',
      'The first run builds this interface, which needs Node.js 22 or newer. Without Node you get a basic fallback page.',
      'Open `http://localhost:8000` if the browser does not open by itself.',
    ],
    extras: [
      'Add one more folder for this run: `aegisscan.bat local --allow "D:\\path\\to\\folder"` (repeat `--allow` for more).',
      'Use another port: `aegisscan.bat local 8010`. Rebuild the interface: `aegisscan.bat local --rebuild`.',
    ],
    run: [
      'Type the folder to scan into the **Scan target** box at the top, or leave the dot to scan the project folder.',
      'Pick options (next step). The defaults are a safe first scan.',
      'Click **Run scan**. The timeline fills in as it works, and **Cancel scan** stops it.',
      'When the status says **Scan ready**, read the sentence at the top: it says what to fix first.',
      'Use **Export** to save the result: **HTML report** to share, **SARIF** for GitHub code scanning, **JSON** for the full data.',
    ],
  },
  {
    id: '2',
    name: 'Any folder',
    command: 'aegisscan.bat any',
    summary: 'Scan a project anywhere on this computer. Still local: nothing is shared.',
    start: [
      'Double-click `aegisscan.bat` and press 2, or run `aegisscan.bat any`.',
      'It stops an older AegisScan on the same port, starts a fresh one with every folder allowed and opens your browser.',
    ],
    extras: [
      'Only this computer can reach it. Do not use this style on a shared or remote machine, because it can read any folder.',
    ],
    run: [
      'Type the full path of the folder into the **Scan target** box at the top, for example `D:\\code\\my-app`.',
      'Pick options (next step). The defaults are a safe first scan.',
      'Click **Run scan**. The timeline fills in as it works, and **Cancel scan** stops it.',
      'When the status says **Scan ready**, read the sentence at the top: it says what to fix first.',
      'Use **Export** to save the result: **HTML report** to share, **SARIF** for GitHub code scanning, **JSON** for the full data.',
    ],
  },
  {
    id: '3',
    name: 'Share',
    command: 'aegisscan.bat share',
    summary: 'Let other people scan their code on your computer through a free Cloudflare tunnel. No account needed.',
    start: [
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
    run: [
      'Open the address you were sent and enter the access token.',
      'Choose **Folder** (it is zipped in your browser and uploaded; dependencies and build output are skipped) or **Git URL** (public repositories only).',
      'Click **Run scan**. A small project takes a minute or two, and a scan stops after 5 minutes.',
      'When the status says **Scan ready**, read the sentence at the top: it says what to fix first.',
      'Use **Export** to save the result before you leave: shared links do not keep results.',
    ],
  },
]

const OPTIONS = [
  ['Static only', 'Built-in tools only (Bandit, Semgrep, Gitleaks, OSV-Scanner and the speed checks). No AI. Fast and fully local.', 'On by default. Use it for a first look.', '123'],
  ['Deep', 'Also asks the AI model (Groq) to review the code, not only the risky parts.', 'When you want a second opinion. Needs a Groq key (More, or `GROQ_API_KEY`).', '123'],
  ['Privacy standard', 'Hides secrets, API keys and passwords before any code goes to the AI.', 'The default.', '123'],
  ['Privacy redact', 'Standard, plus email addresses and IP addresses.', 'Code with personal data in it.', '123'],
  ['Privacy strict', 'Masks every string and keeps the scan fully local: no AI, no patches, no triage.', 'Anything confidential.', '123'],
  ['Generate fix patches (More)', 'Writes a fix for each Medium or higher finding, labelled with where it came from and whether it applies cleanly.', 'When you want a starting point for the fix.', '12'],
  ['AI triage (More)', 'The AI labels each finding likely real, likely false positive or unsure, with a reason. Advice only: it never hides a finding or changes the score.', 'Long lists where you want to sort the noise.', '12'],
]

const PROBLEMS = [
  ['The page does not load', 'AegisScan is not running, or an old copy holds the port. Press 2 in the menu (it restarts the old copy) or start on another port: `aegisscan.bat local 8010`.', '12'],
  ['The page does not load', "The host's computer is off or the address changed. The address is new every time the host starts sharing, so ask for the current one.", '3'],
  ['"This folder is outside the allowed scan roots"', 'Add the folder with `aegisscan.bat local --allow "folder"`, or use style 2 (any folder).', '1'],
  ['A plain fallback page instead of this interface', 'Node.js was not found. Install Node 22 or newer, then run `aegisscan.bat local --rebuild`.', '12'],
  ['A tool shows "Incomplete"', 'That tool timed out or is not installed, so its findings are missing. A clean result then does not prove the code is clean.', '123'],
  ['"That token was not accepted"', 'Check for extra spaces. The host can send the token again or create a new one with `aegisscan.bat share -NewToken`.', '3'],
  ['"Too large" or "too many files"', "Pick the project's own source folder instead of the whole drive.", '3'],
  ['"Could not clone"', 'The repository must be public and the link must start with `https://`.', '3'],
  ['`cloudflared.exe was not found`', 'Download it from Cloudflare, rename it `cloudflared.exe` and put it in `deploy\\tunnel\\`, or run with `-NoTunnel` to test locally.', '3'],
]

const STEPS = ['Start', 'Run a scan', 'Options', 'Results', 'Fix', 'Automate', 'Problems']
const RUN_STEP = 1

const Steps = ({ items }) => <List ordered items={items} />

function readSaved(key, fallback, valid) {
  try {
    const v = window.localStorage.getItem(key)
    return v !== null && valid(v) ? v : fallback
  } catch {
    return fallback
  }
}

function save(key, value) {
  try { window.localStorage.setItem(key, value) } catch { /* private mode: the choice is just not remembered */ }
}

function Panel({ step, style }) {
  const id = style.id
  switch (step) {
    case 0:
      return (
        <>
          <p><Rich text={style.summary} /></p>
          <Cmd>{style.command}</Cmd>
          <List ordered items={style.start} />
          <List items={style.extras} />
          <p className="ag-muted">Running <code className="ag-mono ag-guide-code">aegisscan.bat</code> with no word shows a menu: 1 This project, 2 Any folder, 3 Share.</p>
        </>
      )
    case 1:
      return <Steps items={style.run} />
    case 2: {
      const rows = OPTIONS.filter((o) => o[3].includes(id)).map(([n, w, u]) => [n, w, `Use it: ${u}`])
      return (
        <>
          <Defs rows={rows} />
          {id === '3'
            ? <p className="ag-muted">On a shared link these options show only if the host has set up a Groq key. Otherwise every scan is static only, which is the safest choice.</p>
            : <p className="ag-muted">The <b>More</b> button holds fix patches, AI triage and the Groq key.</p>}
        </>
      )
    }
    case 3:
      return (
        <List items={[
          '**Security score** (0 to 100, higher is safer) counts security findings only. Speed notes and style notes do not lower it. **Optimization score** counts the speed findings.',
          '**Severity** runs Critical, High, Medium, Low, Info. It is shown by shape as well as colour. **Confidence** is how sure the tool is.',
          '**Findings** (right panel) lists every issue with search, severity filters and sorting. **Evidence** shows the code, why it was flagged and a suggested fix. **Activity** is the live log.',
          id === '3'
            ? 'Shared links do not keep results. Reloading the page clears them, and there is no History page, so **Export** first.'
            : 'The left menu has **Findings** and **Files** as tables, **History** for earlier scans and **Logs** for the full log.',
          'An **Incomplete** notice means a tool did not finish, so a clean result is not proof.',
        ]}
        />
      )
    case 4:
      return (
        <>
          <Steps items={[
            'Start with Critical and High. Open a finding and read the Evidence.',
            'Check it is real. Test files and demo code are often flagged on purpose.',
            id === '3'
              ? 'Copy the suggested fix from Evidence, apply it in your project and run your tests.'
              : 'Apply the suggested fix. Read a patch label first: a "Generic template" is only a starting point, and "does not apply cleanly" means review it by hand. Run your tests.',
            'Scan again. A fixed finding disappears.',
            ...(id === '3' ? [] : ['Cannot fix it now? Save a baseline so only new findings show up later:']),
          ]} />
          {id !== '3' && <Cmd>{'aegisscan . --save-baseline baseline.json\naegisscan . --baseline baseline.json'}</Cmd>}
        </>
      )
    case 5:
      return id === '3' ? (
        <>
          <p>Automatic scans on pull requests and commits need AegisScan installed where your code is, so set them up with style 1 or 2.</p>
          <p>Every command-line option is listed in the{' '}
            <a href="https://github.com/KULLOLLITARUN/aegisscan#readme" target="_blank" rel="noopener noreferrer">README</a>.</p>
        </>
      ) : (
        <>
          <p>On a pull request, scan only what changed, show findings on the changed lines and fail the build on a High security finding:</p>
          <Cmd>{'aegisscan . --changed-since origin/main --static-only --fail-on security:high --github-annotations'}</Cmd>
          <p>Before each commit, use the pre-commit hook in the README. It runs fully local on the files you changed. Every command-line option is listed in the{' '}
            <a href="https://github.com/KULLOLLITARUN/aegisscan#readme" target="_blank" rel="noopener noreferrer">README</a>.</p>
        </>
      )
    default:
      return <Defs rows={PROBLEMS.filter((p) => p[2].includes(id)).map(([see, fix]) => [see, fix])} />
  }
}

export default function GuidePage() {
  const { hosted } = useScan()
  const [chosen, setChosen] = useState(() => readSaved('aegis-guide-style', '1', (v) => STYLES.some((s) => s.id === v)))
  const [stepState, setStepState] = useState(0) // only the style is remembered: the guide always opens at its first step
  const [touched, setTouched] = useState(false)
  // On a shared link (known only once the server config loads) start on style 3 at "Run a scan", until the reader chooses.
  const styleId = hosted && !touched ? '3' : chosen
  const step = hosted && !touched ? RUN_STEP : stepState
  const heading = useRef(null)
  const moved = useRef(false)
  const style = STYLES.find((s) => s.id === styleId) ?? STYLES[0]

  useEffect(() => {
    if (!moved.current) { moved.current = true; return }
    heading.current?.focus()
  }, [step, styleId])

  const pickStyle = (id) => { setTouched(true); setChosen(id); setStepState(0); save('aegis-guide-style', id) }
  const goTo = (n) => { setTouched(true); setStepState(n) }

  return (
    <div className="ag-pagebody ag-guide">
      <header className="ag-pagehead">
        <h1>Guide</h1>
        <p className="ag-muted">Pick how you run AegisScan. The guide then shows only the steps for that style.</p>
      </header>

      <div className="ag-guide-pick">
        <span className="ag-muted" id="g-style-label">How do you run it?</span>
        <div className="ag-seg" role="group" aria-labelledby="g-style-label">
          {STYLES.map((s) => (
            <button key={s.id} type="button" aria-pressed={styleId === s.id} onClick={() => pickStyle(s.id)}>
              {s.id} {s.name}
            </button>
          ))}
        </div>
        {hosted && <p className="ag-guide-note" role="note">You opened a shared link, so the host already started AegisScan. Style 3 is selected and the guide starts at Run a scan.</p>}
      </div>

      <nav className="ag-guide-steps" aria-label="Guide steps">
        {STEPS.map((label, i) => (
          <button key={label} type="button" className="ag-chip" aria-pressed={step === i} aria-current={step === i ? 'step' : undefined} onClick={() => goTo(i)}>
            {label}
          </button>
        ))}
      </nav>

      <section className="ag-box ag-guide-sec" aria-labelledby="g-title">
        <p className="ag-muted ag-guide-count">Style {style.id}: {style.name}. Step {step + 1} of {STEPS.length}</p>
        <h2 id="g-title" ref={heading} tabIndex={-1}>{STEPS[step]}</h2>
        <Panel step={step} style={style} />
        <div className="ag-guide-nav">
          <button type="button" className="ag-btn" disabled={step === 0} onClick={() => goTo(step - 1)}>Back</button>
          {step < STEPS.length - 1
            ? <button type="button" className="ag-btn ag-btn--primary" onClick={() => goTo(step + 1)}>{`Next: ${STEPS[step + 1]}`}</button>
            : <button type="button" className="ag-btn" onClick={() => goTo(0)}>Back to the start</button>}
        </div>
      </section>
    </div>
  )
}
