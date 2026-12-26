import { normSeverity } from '../constants'
import { parseTs } from './time'
import { pickFixFirst } from './fixfirst'

const norm = (p) => String(p || '').replace(/\\/g, '/').toLowerCase().replace(/\/+$/, '')

export function scoreLabel(s) {
  if (s == null) return ''
  return s >= 90 ? 'Excellent' : s >= 75 ? 'Good' : s >= 55 ? 'Fair' : s >= 30 ? 'Poor' : 'Critical'
}

/** Tools that did not run or did not finish, as [tool, reason] pairs. Their findings may be missing. */
export const incompleteTools = (result) => Object.entries(result?.static_tool_issues ?? {})

/** The sentence that leads the score. A clean answer from an incomplete scan says that it is incomplete. */
export function verdictSentence(findings, incomplete = false) {
  const list = findings ?? []
  if (!list.length) return incomplete ? 'No findings, but the scan is incomplete.' : 'No findings in this scan.'
  const c = list.filter((f) => normSeverity(f.severity) === 'critical').length
  const h = list.filter((f) => normSeverity(f.severity) === 'high').length
  if (!c && !h) return incomplete ? 'No critical or high issues found, but the scan is incomplete.' : 'No critical or high issues found.'
  const parts = `${c ? `${c} critical` : ''}${c && h ? ' and ' : ''}${h ? `${h} high` : ''}`
  return `${parts} ${c + h === 1 ? 'issue needs' : 'issues need'} fixing first.`
}

/**
 * Where to start: the first critical or high finding in the "fix these first" order (claimed findings before
 * audit notes, test code and AI remarks left out). Null when there is nothing critical or high.
 */
export function startPick(findings) {
  const list = pickFixFirst(findings, () => false, Infinity)
  return list.find((f) => ['critical', 'high'].includes(normSeverity(f.severity))) ?? null
}

/** That finding as a sentence, by its issue type and file. Null when it has no issue type to name. */
export function startHint(findings) {
  const pick = startPick(findings)
  if (!pick?.issue_type) return null
  const file = String(pick.file_path || '').replace(/\\/g, '/').split('/').pop()
  return file ? `Start with ${pick.issue_type} in ${file}.` : `Start with ${pick.issue_type}.`
}

/**
 * The most recent history row for the same target that was made BEFORE the current scan.
 * (History is newest first. Without the time check, opening an older result while a newer scan
 * exists compared it with the future one and reported a drop that never happened.)
 * When either time cannot be read, a row is kept rather than guessing it away.
 */
export function previousScan(history, result) {
  if (!result) return null
  const now = parseTs(result.scan_timestamp)?.getTime() ?? null
  return (
    (history ?? []).find((h) => {
      if (h.scan_id === result.scan_id || norm(h.target_path) !== norm(result.target_path)) return false
      const then = parseTs(h.timestamp)?.getTime() ?? null
      return now === null || then === null || then <= now
    }) || null
  )
}

/** Signed score change versus the previous scan, or null when there is nothing to compare. */
export function scoreDelta(current, prev) {
  if (current == null || prev == null) return null
  return Math.round((current - prev) * 10) / 10
}
