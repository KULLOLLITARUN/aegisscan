import { scoreLabel, verdictSentence, incompleteTools, startHint, startPick, previousScan, scoreDelta } from '../../lib/verdict'
import { scoreStatus, statusVar } from '../../lib/score'
import { fixDirection } from '../../lib/fixfirst'
import { useFixHints } from '../../lib/useFixHints'
import { CATEGORY_LABEL, normCategory } from '../../constants'
import { stepStates } from '../../lib/steps'
import ScoreNumber from '../ScoreNumber'
import IncompleteNote from '../findings/IncompleteNote'
import { useScan } from '../../context/ScanContext'

const nf = new Intl.NumberFormat('en', { maximumFractionDigits: 1, minimumFractionDigits: 1 })

const MAX_STEPS = 8

// Let a long file name wrap after an underscore, dot or slash instead of in the middle of a word.
const breakable = (text) => text.split(/(?<=[_./])/).flatMap((part, i) => (i ? [<wbr key={i} />, part] : [part]))

function Live({ steps, liveSec }) {
  // A long scan reports many steps; show the latest ones so the list never runs into the text below it.
  const shown = steps.slice(-MAX_STEPS)
  const hidden = steps.length - shown.length
  const states = stepStates(steps)
  const hiddenDone = states.slice(0, hidden).filter((s) => s === 'done').length
  const hiddenStarted = hidden - hiddenDone
  return (
    <div role="status" aria-label="Scan in progress, score not ready">
      <div className="ag-label">Security score</div>
      <div className="ag-live-head">
        <span className="ag-hero ag-live-hero">Scanning<small className="ag-mono">{Math.floor(liveSec)} s</small></span>
        <p className="ag-live-note">The score appears when the scan finishes. Some steps, like Semgrep, can take a few minutes.</p>
      </div>
      <ol className="ag-steps ag-mono" aria-label="Scan steps so far">
        {hidden > 0 && <li className={hiddenStarted ? 'started' : 'done'}><span className="ag-step-mark" aria-hidden="true">{hiddenStarted ? '>' : '+'}</span><span>{hidden} earlier steps</span><span className="ag-step-state">{hiddenStarted ? `${hiddenDone} done, ${hiddenStarted} started` : 'done'}</span></li>}
        {shown.map((s, i) => {
          const state = states[hidden + i]
          return (
            <li key={`${s}-${i}`} className={state === 'running' ? 'active' : state}>
              <span className="ag-step-mark" aria-hidden="true">{state === 'done' ? '+' : '>'}</span>
              <span>{s}</span>
              <span className="ag-step-state">{state}</span>
            </li>
          )
        })}
      </ol>
    </div>
  )
}

function DeltaLine({ result, history, historyStatus }) {
  const prev = previousScan(history, result)
  const d = scoreDelta(result.security_score, prev?.security_score)
  if (d === null) {
    const text = historyStatus === 'loading' ? 'Checking history' : historyStatus === 'error' ? 'History unavailable' : 'No earlier scan of this target'
    return <span className="ag-delta ag-mono">{text}</span>
  }
  if (d === 0) return <span className="ag-delta ag-mono">No change since last scan</span>
  return (
    <span className={`ag-delta ag-mono ${d < 0 ? 'worse' : 'better'}`}>
      {d < 0 ? 'Down' : 'Up'} {nf.format(Math.abs(d))} since last scan
    </span>
  )
}

/** The verdict block drawn on the canvas. Every number comes from the ScanResult or /api/history. */
export default function Verdict({ result, scanning, error, history, historyStatus, steps = [], liveSec = 0 }) {
  const { diff, token } = useScan()
  const hints = useFixHints(token)
  if (scanning) return <div className="ag-score"><Live steps={steps} liveSec={liveSec} /></div>

  // "No change since last scan" already says it, so the new/fixed line is only shown when it adds something.
  const noScoreChange = result ? scoreDelta(result.security_score, previousScan(history, result)?.security_score) === 0 : false
  // After a failed scan `result` can still hold an earlier scan; never show its numbers as if they were this scan's.
  const usable = result && !error
  const noFiles = usable && result.files_analyzed === 0
  const has = usable && !noFiles && result.security_score != null
  const sec = has ? result.security_score : null
  const opt = usable && !noFiles ? result.optimization_score : null
  const hint = usable && !noFiles ? startHint(result.findings) : null
  // Tools name a finding after their own rule ("Hashlib"), so say what to do about it as well.
  const pick = hint ? startPick(result.findings) : null
  const direction = pick ? fixDirection(pick, hints) : ''

  return (
    <div className="ag-score">
      <p className="ag-verdict">
        {error ? 'The scan did not finish.' : noFiles ? 'No files were analysed.' : result ? verdictSentence(result.findings, incompleteTools(result).length > 0) : 'Run a scan to see a verdict.'}
      </p>
      {noFiles && <p className="ag-start">Nothing was scored. Check that the folder holds supported source files.</p>}
      {usable && <IncompleteNote result={result} short />}
      {hint && <p className="ag-start">{breakable(hint)}</p>}
      {pick && <p className="ag-startfix">{direction ? `Fix: ${direction}.` : `Type of issue: ${CATEGORY_LABEL[normCategory(pick.category)]}.`}</p>}
      <div className="ag-scorerow">
        <span className="ag-label">Security score</span>
        <div className="ag-hero ag-hero-sm" aria-label={has ? `Security score ${nf.format(sec)} out of 100, ${scoreLabel(sec)}` : 'No score yet'}>
          {has ? <ScoreNumber key={result.scan_id} value={sec} /> : '--'}
          <small>/ 100</small>
          {has && (
            <span className="ag-status-chip" aria-hidden="true">
              <i className="ag-dot" style={{ '--c': statusVar(scoreStatus(sec)) }} />{scoreLabel(sec)}
            </span>
          )}
        </div>
      </div>
      <div className="ag-ruler" aria-hidden="true">
        {has && <i key={result.scan_id} style={{ '--v': Math.min(1, Math.max(0, sec / 100)), '--c': statusVar(scoreStatus(sec)) }} />}
      </div>
      <div className="ag-ruler-labels ag-mono" aria-hidden="true"><span>0</span><span>50</span><span>100</span></div>
      {result && !error && <DeltaLine result={result} history={history} historyStatus={historyStatus} />}
      {result && !error && diff && !(noScoreChange && diff.newIds.size === 0 && diff.fixed.length === 0) && (
        <span className="ag-delta ag-mono ag-newfixed">
          <b>{diff.newIds.size}</b> new, <b>{diff.fixed.length}</b> fixed since the previous scan
        </span>
      )}
      <div className="ag-opt">
        <span className="ag-label">Performance score</span>
        <span />
        <span>
          <span className="ag-num">{opt != null ? nf.format(opt) : '--'}</span>
          <span className="ag-muted" style={{ fontSize: 'var(--text-sm)', marginLeft: 'var(--space-xs)' }}>{scoreLabel(opt)}</span>
        </span>
      </div>
      {usable && !noFiles && <p className="ag-optnote">Counts performance findings only, such as slow patterns. 100 means none were found.</p>}
    </div>
  )
}
