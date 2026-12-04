/** Forward-slash a path and make it relative to the scan target when it lies inside it. */
export function relPath(filePath, targetPath) {
  const f = String(filePath || '').replace(/\\/g, '/')
  const t = String(targetPath || '').replace(/\\/g, '/').replace(/\/+$/, '')
  if (t && f.toLowerCase().startsWith(t.toLowerCase() + '/')) return f.slice(t.length + 1)
  return f
}

/** Forward slashes, no trailing slash: for comparing scan targets. */
export function normPath(p) {
  let s = String(p || '').replaceAll('\\', '/')
  while (s.length > 1 && s.endsWith('/')) s = s.slice(0, -1)
  return s
}

/**
 * Shorten a log line: a path inside the scan target becomes relative to it, and the target
 * itself becomes its folder name. Matches either slash style and ignores case.
 */
export function shortenTarget(message, targetPath) {
  const t = normPath(targetPath)
  const text = String(message ?? '')
  if (t.length < 4) return text
  const esc = (s) => s.replaceAll(/[.*+?^${}()|[\]\\]/g, String.raw`\$&`)
  const body = t.split('/').map(esc).join(String.raw`[\\/]`)
  const inside = new RegExp(body + String.raw`[\\/]+`, 'gi')
  const exact = new RegExp(body, 'gi')
  const name = t.split('/').pop() || t
  return text.replace(inside, '').replace(exact, name)
}

export function baseName(p) {
  const parts = String(p).split('/')
  return parts[parts.length - 1] || p
}

/** A long relative path shortened to its last two parts for list rows; the full value belongs in a title. */
export function shortRel(p, max = 40) {
  const s = String(p ?? '')
  if (s.length <= max) return s
  const parts = s.split('/')
  return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : s
}
