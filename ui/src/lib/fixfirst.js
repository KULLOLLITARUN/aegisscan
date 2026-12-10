import { normCategory } from '../constants'
import { parseNotes } from './notes'
import { sortFindings } from './scene'

export const FIX_FIRST_COUNT = 5

/**
 * The findings to fix first: the queue's own order (severity, then confidence), no new ranking.
 * Claimed findings come before audit notes (a dangerous API is used, nothing shows outside input reaches it).
 * Findings the user triaged, and findings the scanner down-weighted for another reason (test code, CI notes,
 * AI remarks), are left out; they stay in the queue behind its toggles.
 */
export function pickFixFirst(findings, isTriaged = () => false, count = FIX_FIRST_COUNT) {
  const claimed = []
  const audit = []
  for (const f of findings ?? []) {
    if (isTriaged(f)) continue
    const keys = parseNotes(f.explanation).notes.map((n) => n.key)
    if (keys.length === 0) claimed.push(f)
    else if (keys.length === 1 && keys[0] === 'audit') audit.push(f)
  }
  return [...sortFindings(claimed), ...sortFindings(audit)].slice(0, count)
}

/**
 * The server's one-line fix direction for the finding's weakness, or ''. Dependency findings get none:
 * their CWE describes the bug inside the package, and the fix is an upgrade, not a code change.
 */
export function fixDirection(finding, hints) {
  if (!hints || normCategory(finding?.category) === 'dependencies') return ''
  for (const cwe of finding?.cwe ?? []) {
    if (typeof hints[cwe] === 'string') return hints[cwe]
  }
  return ''
}
