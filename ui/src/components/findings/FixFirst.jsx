import { useMemo, useState } from 'react'
import { SEVERITY_LABEL, normSeverity, sourceLabel } from '../../constants'
import { relPath, shortRel } from '../../lib/paths'
import { pickFixFirst, fixDirection } from '../../lib/fixfirst'
import { useFixHints } from '../../lib/useFixHints'
import { parseNotes } from '../../lib/notes'
import { useScan } from '../../context/ScanContext'
import FixPromptButton, { BlockedPrompt } from './FixPromptButton'

/**
 * "Fix these first": the top of the queue with the weakness, where it is, the direction of the fix and a
 * button for the fix prompt. Same order as the queue below it; nothing here is scored or ranked anew.
 */
export default function FixFirst({ result, selectedId, onSelect }) {
  const { triageOf, token } = useScan()
  const hints = useFixHints(token)
  const [blocked, setBlocked] = useState(null)
  const picks = useMemo(() => pickFixFirst(result?.findings, (f) => !!triageOf(f)), [result, triageOf])
  if (!picks.length) return null
  return (
    <section className="ag-fixfirst" aria-labelledby="ag-fixfirst-h">
      <h2 id="ag-fixfirst-h" className="ag-fixfirst-h">Fix these first</h2>
      <ol>
        {picks.map((f) => {
          const s = normSeverity(f.severity)
          const dir = fixDirection(f, hints)
          const isAudit = parseNotes(f.explanation).notes.some((n) => n.key === 'audit')
          const loc = `${relPath(f.file_path, result.target_path)}:${f.line_start}`
          return (
            <li key={f.id} className={`ag-ff${isAudit ? ' ag-ff--audit' : ''}`}>
              <button type="button" className="ag-ff-main" aria-current={f.id === selectedId ? 'true' : undefined} onClick={() => onSelect(f.id)}>
                <span className="ag-g"><i className={`ag-sq s-${s}`} /><span className="visually-hidden">{SEVERITY_LABEL[s]}</span></span>
                <span>
                  <span className="ag-issue">{f.issue_type}{isAudit && <span className="ag-ff-tag">Audit note</span>}</span>
                  <span className="ag-sub">
                    <span className="ag-mono ag-loc" title={loc}>{shortRel(loc)}</span>
                    <span>{sourceLabel(f.rule_source)}</span>
                  </span>
                  {dir && <span className="ag-ff-dir"><span className="ag-ff-dirlabel">Fix: </span>{dir}</span>}
                </span>
              </button>
              <FixPromptButton finding={f} result={result} small primary={false} onBlocked={(text) => setBlocked(text ? { id: f.id, text } : null)} />
              {blocked && blocked.id === f.id ? <BlockedPrompt text={blocked.text} /> : null}
            </li>
          )
        })}
      </ol>
    </section>
  )
}
