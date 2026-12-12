/**
 * The `[[suppress]]` entry for one finding, ready to paste into .aegisscan.toml.
 * The reason is left empty on purpose: the scanner skips an entry with no reason (and says so), so a snippet
 * pasted without thought hides nothing. Returns '' when the finding has no fingerprint (an older result).
 */
export function suppressSnippet(finding) {
  const fp = String(finding?.fingerprint ?? '').trim().toLowerCase()
  if (!/^[0-9a-f]{16}$/.test(fp)) return ''
  return `[[suppress]]\nfingerprint = "${fp}"\nreason = ""   # required\n`
}
