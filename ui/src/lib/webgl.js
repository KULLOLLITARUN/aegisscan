/** True when the browser can make a WebGL context. The map falls back to the list when it cannot. */
export function webglAvailable() {
  try {
    const c = document.createElement('canvas')
    return !!(c.getContext('webgl2') || c.getContext('webgl'))
  } catch {
    return false
  }
}

/**
 * A CSS colour (the tokens are oklch) as a #rrggbb string three.js understands, via a 1x1 canvas.
 * Returns the fallback when the browser cannot parse the colour.
 */
export function cssColorToHex(value, fallback = '#888888') {
  try {
    const ctx = document.createElement('canvas').getContext('2d', { willReadFrequently: true })
    ctx.canvas.width = ctx.canvas.height = 1
    ctx.fillStyle = '#010203'
    ctx.fillStyle = value
    ctx.fillRect(0, 0, 1, 1)
    const [r, g, b] = ctx.getImageData(0, 0, 1, 1).data
    if (r === 1 && g === 2 && b === 3) return fallback   // fillStyle did not change: unparsable
    return `#${[r, g, b].map((n) => n.toString(16).padStart(2, '0')).join('')}`
  } catch {
    return fallback
  }
}
