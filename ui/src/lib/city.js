import { SEVERITIES } from '../constants'

export const MAX_BUILDINGS = 120
const SPACING = 1.7
const MIN_H = 0.35
const MAX_H = 6

/**
 * Layout for the Files map. One building per file that has findings; nothing else is invented.
 * Height is the number of findings, scaled so the tallest is MAX_H (the legend states the real count).
 * Footprints are equal: the API carries no per-file size. Files come worst-count-first, so the tallest
 * buildings sit at the front-left. At most MAX_BUILDINGS are drawn; `hidden` counts the rest.
 * @param {Array<[string, Array<{severity?: string}>]>} files path and findings per file
 * @param {(findings: object[]) => string} worstOf the file's worst severity
 */
export function buildCity(files, worstOf) {
  const shown = files.slice(0, MAX_BUILDINGS)
  const maxCount = Math.max(1, ...shown.map(([, fs]) => fs.length))
  const cols = Math.max(1, Math.ceil(Math.sqrt(shown.length)))
  const rows = Math.max(1, Math.ceil(shown.length / cols))
  const cells = shown.map(([path, fs], i) => ({
    path,
    count: fs.length,
    worst: SEVERITIES.includes(worstOf(fs)) ? worstOf(fs) : 'info',
    x: ((i % cols) - (cols - 1) / 2) * SPACING,
    z: (Math.floor(i / cols) - (rows - 1) / 2) * SPACING,
    h: MIN_H + (MAX_H - MIN_H) * (fs.length / maxCount),
  }))
  return { cells, hidden: files.length - shown.length, maxCount, extent: Math.max(cols, rows) * SPACING }
}
