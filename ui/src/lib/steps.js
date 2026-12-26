// "LLM analysis: 22/934 chunks" repeats with a new count hundreds of times: one step, showing the latest count.
const counterKey = (ph) => ph.replace(/\d+\s*\/\s*\d+/, '#')

/** Steps the scanner has actually reported so far (from the stream), in order. */
export function liveSteps(events) {
  const phases = (events || []).filter((e) => e.kind === 'progress' && e.phase).map((e) => e.phase)
  const out = []
  for (const ph of phases) {
    const last = out[out.length - 1]
    if (last === ph) continue
    if (last !== undefined && counterKey(last) === counterKey(ph) && counterKey(ph) !== ph) {
      out[out.length - 1] = ph
      continue
    }
    out.push(ph)
  }
  // "Static analysis" is superseded by "Static analysis: Bandit" and so on
  return out.filter((ph, i) => !(out[i + 1] || '').startsWith(`${ph}:`))
}

const isTool = (step) => step.startsWith('Static analysis: ')

/**
 * The state shown next to each step. The static tools run side by side and the scanner reports only when each
 * one starts, so a tool is "started" until the scan has moved on to a later stage, which means all of them ended.
 */
export function stepStates(steps) {
  const lastTool = steps.findLastIndex(isTool)
  const toolsEnded = lastTool < steps.length - 1
  return steps.map((step, i) => {
    if (isTool(step)) return toolsEnded ? 'done' : 'started'
    return i === steps.length - 1 ? 'running' : 'done'
  })
}
