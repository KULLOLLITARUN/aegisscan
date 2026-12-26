/**
 * Where each scan sits on the trend's time axis, from 0 (first) to 1 (last), by its date.
 * `times` are milliseconds, oldest first. Without a usable span the scans are spaced evenly; one sits in the middle.
 */
export function trendPositions(times) {
  const last = times.length - 1
  if (last < 1) return times.map(() => 0.5)
  const span = times[last] - times[0]
  if (!(span > 0) || times.some((t) => !Number.isFinite(t))) return times.map((_, i) => i / last)
  return times.map((t) => Math.min(1, Math.max(0, (t - times[0]) / span)))
}
