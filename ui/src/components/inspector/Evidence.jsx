import { useState } from 'react'
import { SEVERITY_LABEL, TRIAGE_LABEL, TRIAGE_VERDICT_LABEL, patchLabel, normSeverity, sourceLabel } from '../../constants'
import CategoryTag from '../findings/CategoryTag'
import NoteBadges from '../findings/NoteBadges'
import { parseNotes } from '../../lib/notes'
import { useToast } from '../../context/ToastContext'
import { useScan } from '../../context/ScanContext'
import FindingFlags from '../findings/FindingFlags'
import { relPath, baseName } from '../../lib/paths'
import { highlight, parseDiff } from './highlight.jsx'
import FixPromptButton, { BlockedPrompt } from '../findings/FixPromptButton'
import { suppressSnippet } from '../../lib/suppress'

/** Mark a finding a false positive or an accepted risk (local mode), or reopen it. */
function TriageActions({ finding }) {
  const { canKeep, triageOf, setTriage } = useScan()
  const { toast } = useToast()
  if (!canKeep) return null
  const current = triageOf(finding)
  const decide = async (status) => {
    try {
      await setTriage(finding, status)
      toast(status ? `Marked as ${TRIAGE_LABEL[status].toLowerCase()}` : 'Reopened')
    } catch (err) {
      toast(err?.message || 'Could not save that decision', 'err')
    }
  }
  if (current) {
    return <button type="button" className="ag-btn" onClick={() => decide(null)}>Reopen ({TRIAGE_LABEL[current]})</button>
  }
  return (
    <>
      <button type="button" className="ag-btn" onClick={() => decide('false_positive')}>Mark false positive</button>
      <button type="button" className="ag-btn ag-btn--ghost" onClick={() => decide('accepted')}>Accept risk</button>
    </>
  )
}

/** The finding's fingerprint and a ready [[suppress]] entry for .aegisscan.toml. Shown only when the result has one. */
function FingerprintBlock({ finding }) {
  const { toast } = useToast()
  const snippet = suppressSnippet(finding)
  if (!snippet) return null
  const copy = async (text, done) => {
    try {
      await navigator.clipboard.writeText(text)
      toast(done)
    } catch {
      toast('Copy was blocked by the browser', 'err')
    }
  }
  return (
    <details className="ag-fp">
      <summary>Fingerprint and suppress entry</summary>
      <p className="ag-muted">
        The fingerprint stays the same across scans. To hide this finding, paste the entry below into <code>.aegisscan.toml</code> and
        fill in the reason. An entry with no reason is ignored.
      </p>
      <div className="ag-fp-id">
        <code>{finding.fingerprint}</code>
        <button type="button" className="ag-btn ag-btn--sm" onClick={() => copy(finding.fingerprint, 'Fingerprint copied')}>Copy fingerprint</button>
      </div>
      <Code>{snippet.trimEnd().split('\n').map((l, i) => <span key={i}>{l}</span>)}</Code>
      <button type="button" className="ag-btn ag-btn--sm" onClick={() => copy(snippet, 'Suppress entry copied')}>Copy suppress entry</button>
    </details>
  )
}

function Code({ children }) {
  return <pre className="ag-code">{children}</pre>
}

export default function Evidence({ finding, result, scanning }) {
  const { toast } = useToast()
  // A prompt the browser refused to copy, kept with the finding it belongs to.
  const [blocked, setBlocked] = useState(null)

  if (scanning) {
    return <div className="ag-state" role="status"><h3>Scan in progress</h3><p>Evidence is available once the scan completes.</p></div>
  }
  if (!finding) {
    return (
      <div className="ag-state">
        <h3>Select a finding</h3>
        <p>Pick a pin on the canvas or a row in the Findings tab. Its evidence, the reason it was raised and a suggested fix appear here.</p>
      </div>
    )
  }

  const sev = normSeverity(finding.severity)
  const loc = `${relPath(finding.file_path, result?.target_path)}:${finding.line_start}${finding.line_end && finding.line_end !== finding.line_start ? `-${finding.line_end}` : ''}`
  const start = Number.isFinite(finding.line_start) && finding.line_start > 0 ? finding.line_start : null
  const rawLines = String(finding.evidence ?? '').replace(/\r\n/g, '\n').split('\n')
  // Some tools (bandit) already prefix each snippet line with its line number: use those, do not number twice.
  const embedded = rawLines.some((l) => l.trim()) && rawLines.filter((l) => l.trim()).every((l) => /^\s*\d+(\s|$)/.test(l))
  const evidenceLines = rawLines
    .map((l, i) => {
      const m = embedded ? l.match(/^\s*(\d+)(?:\s(.*))?$/) : null
      return m ? { n: Number(m[1]), text: m[2] ?? '' } : { n: start ? start + i : null, text: l }
    })
    .filter((l, i, a) => !(embedded && l.text.trim() === '' && i === a.length - 1))
  const diff = finding.fix_patch ? parseDiff(finding.fix_patch) : null
  // A suggested fix that is only a web address (Bandit's documentation link) is a reference, not a fix.
  const isReference = !finding.fix_patch && /^https?:\/\/[^\s<>"']+$/.test(String(finding.suggested_fix ?? '').trim())
  const fixText = isReference ? '' : finding.fix_patch || finding.suggested_fix || ''

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(fixText)
      toast(finding.fix_patch ? 'Patch copied' : 'Fix copied')
    } catch {
      toast('Copy was blocked by the browser', 'err')
    }
  }
  const { text: explanation } = parseNotes(finding.explanation)

  return (
    <div className="ag-detail">
      <span className="ag-sevline">
        <i className={`ag-sq s-${sev}`} style={{ color: `var(--sev-${sev})` }} />
        {SEVERITY_LABEL[sev]}
        <CategoryTag category={finding.category} />
      </span>
      <h3>{finding.issue_type}<FindingFlags finding={finding} /></h3>
      <div className="ag-facts">
        <div>Confidence<b>{Math.round((finding.confidence ?? 0) * 100)}%</b></div>
        <div>Location<b title={loc}>{baseName(relPath(finding.file_path, result?.target_path))}:{finding.line_start}</b></div>
        <div>Source<b>{sourceLabel(finding.rule_source)}</b></div>
        {(finding.cwe?.length > 0 || finding.owasp?.length > 0) && (
          <div className="ag-fact-wide">Weakness
            <b>
              {finding.cwe.map((c, i) => (
                <span key={c}>
                  {i > 0 && ', '}
                  <a href={`https://cwe.mitre.org/data/definitions/${String(c).replace(/\D/g, '')}.html`} target="_blank" rel="noopener noreferrer">{c}</a>
                </span>
              ))}
              {finding.owasp?.length > 0 && <span className="ag-muted">{finding.cwe?.length > 0 ? ' · ' : ''}{finding.owasp.join('; ')}</span>}
            </b>
          </div>
        )}
      </div>
      <NoteBadges explanation={finding.explanation} />
      {explanation && <p>{explanation}</p>}
      {finding.triage_verdict && (
        <div>
          <div className="ag-sub-h">AI triage (advisory)</div>
          <p>
            <b>{TRIAGE_VERDICT_LABEL[finding.triage_verdict] ?? finding.triage_verdict}.</b>{' '}
            {finding.triage_reason}
          </p>
        </div>
      )}
      <div>
        <div className="ag-sub-h">Evidence</div>
        {finding.evidence ? (
          <Code>
            {evidenceLines.map((l, i) => (
              <span
                key={i}
                className={!embedded || (l.n >= finding.line_start && l.n <= (finding.line_end ?? finding.line_start)) ? 'hit' : undefined}
                style={{ '--sev': `var(--sev-${sev})` }}
              >
                <span className="ln">{l.n ?? ''}</span>{highlight(l.text)}
              </span>
            ))}
          </Code>
        ) : <p>No code snippet was captured for this finding.</p>}
      </div>
      <div>
        <div className="ag-sub-h">{isReference ? 'Reference (documentation, not a fix)' : 'Suggested fix'}</div>
        {finding.fix_patch && (
          <p className="ag-muted" style={finding.patch_applies === false ? { color: 'var(--sev-high)' } : undefined}>
            {patchLabel(finding.patch_source, finding.patch_applies)}
          </p>
        )}
        {diff ? (
          <Code>
            {diff.map((l, i) => (
              <span key={i} className={l.kind === 'add' ? 'add' : l.kind === 'del' ? 'del' : ''}>
                {l.kind === 'hunk'
                  ? <span className="c">{l.text}</span>
                  : <><span className="sign">{l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' '}</span>{highlight(l.text)}</>}
              </span>
            ))}
          </Code>
        ) : isReference ? (
          <p className="ag-ref"><a href={String(finding.suggested_fix).trim()} target="_blank" rel="noopener noreferrer">{String(finding.suggested_fix).trim()}</a></p>
        ) : finding.suggested_fix ? (
          <Code>
            {String(finding.suggested_fix).replace(/\r\n/g, '\n').split('\n').map((l, i) => (
              <span key={i} className="add"><span className="sign">+</span>{highlight(l)}</span>
            ))}
          </Code>
        ) : <p>No fix was suggested for this finding.</p>}
      </div>
      <div className="ag-actions">
        <FixPromptButton finding={finding} result={result} onBlocked={(text) => setBlocked(text ? { id: finding.id, text } : null)} />
        {fixText ? (
          <button type="button" className="ag-btn" onClick={copy}>
            {finding.fix_patch ? 'Copy patch' : 'Copy fix'}
          </button>
        ) : null}
        <TriageActions finding={finding} />
      </div>
      <p id="ag-fixprompt-note" className="ag-actions-note">
        The fix prompt holds this code, the proof and the steps, for your own coding agent. It is built on this machine; no AI is called.
      </p>
      {blocked && blocked.id === finding.id ? <BlockedPrompt text={blocked.text} /> : null}
      <FingerprintBlock finding={finding} />
    </div>
  )
}
