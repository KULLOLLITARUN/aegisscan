const RAD = Math.PI / 180
const TILT = 58          // rotateX of the scene
const TURNS = [20, 32, 44] // the resting turn and both ends of the sway
const NEAR = 1.14        // perspective makes the near corner look larger

/**
 * Scale and centre for the floor so that it stays clear of what is drawn around it: the score column on the
 * left, and (in wide windows) the hint above and the scan details below. The user can still zoom and turn it.
 * In narrow windows the score is not on the stage, so the floor gets all of it.
 */
export function fitFloor({ stageW, stageH, w, h, pin, narrow, wide }) {
  const box = narrow
    ? { left: 16, top: 16, right: stageW - 16, bottom: stageH - 60 }
    : wide
      ? { left: 396, top: 150, right: stageW - 16, bottom: stageH - 132 }
      : { left: 320, top: 64, right: stageW - 12, bottom: stageH - 48 }
  const fw = w + 80
  const fh = h + 80
  const across = Math.max(...TURNS.map((t) => fw * Math.cos(t * RAD) + fh * Math.sin(t * RAD))) * NEAR
  const deep = Math.max(...TURNS.map((t) => fw * Math.sin(t * RAD) + fh * Math.cos(t * RAD))) * Math.cos(TILT * RAD) * NEAR
  const above = pin * Math.sin(TILT * RAD) * 0.6 // the back corner has room for part of a pin
  const k = Math.max(0.3, Math.min(1.5, (box.right - box.left) / across, (box.bottom - box.top) / (deep + above)))
  return { k, x: (box.left + box.right) / 2, y: (box.top + box.bottom + above * k) / 2 }
}
