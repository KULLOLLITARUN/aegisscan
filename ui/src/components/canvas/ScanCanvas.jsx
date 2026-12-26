import { useEffect, useRef, useState } from 'react'
import { SEVERITY_LABEL } from '../../constants'
import { useScan } from '../../context/ScanContext'
import { useRaf, prefersReducedMotion } from '../../lib/useRaf'
import { fitFloor } from '../../lib/fitfloor'
import { incompleteTools } from '../../lib/verdict'
import ScanErrorBody from '../findings/ScanErrorBody'

const BASE_ROT = -32
const SWAY = 12
const SWAY_INTRO_MS = 14000
// The breakpoints of aegis.css (62rem and 80rem) in pixels.
const NARROW = 992
const WIDE = 1280
const DEFAULT_HINT = 'Drag to turn the floor, scroll to zoom. Each tile is a file and each pin a finding. Taller means more confident.'
const SEV_LEGEND = ['critical', 'high', 'medium', 'low', 'info']

const pinLabel = (f, sev, rel) =>
  `${f.issue_type}, ${rel} line ${f.line_start}, ${SEVERITY_LABEL[sev]} severity, ${Math.round((f.confidence ?? 0) * 100)} percent confidence`

/**
 * The 3D floor-plan scan volume (CSS 3D, no WebGL). One tile per file with findings, one pin per
 * finding. Drag or arrow keys rotate, wheel or +/- zoom, selecting a finding moves the camera to it.
 */
export default function ScanCanvas({
  scene, liveScene, liveHits, result, scanning, error,
  selectedId, onSelect, hoverId, onHover, planeRef, visible, tilesDone, livePlane, phase, onRun,
}) {
  const { hosted } = useScan()
  const stageRef = useRef(null)
  const sceneRef = useRef(null)
  const view = useRef({ offset: 0, zoom: 1, cam: { x: 0, y: 0, z: 1 }, camT: { x: 0, y: 0, z: 1 }, drag: null })
  // Sway is an intro: it runs for a while after a result arrives, then eases to a stop so an idle
  // canvas costs nothing. Turning "Auto sway" on by hand keeps it going.
  const [sway, setSway] = useState(false)
  const userSway = useRef(false)
  const swayRef = useRef(sway)
  const amp = useRef(0)
  const lastTransform = useRef('')
  const size = useRef({ w: scene.floorW, h: scene.floorH, pin: 0 })
  const t0 = useRef(performance.now())
  const reduced = useRef(prefersReducedMotion())

  useEffect(() => {
    swayRef.current = sway
  }, [sway])

  const scanId = result?.scan_id
  useEffect(() => {
    if (!scanId || reduced.current || userSway.current) return undefined
    setSway(true)
    const id = setTimeout(() => { if (!userSway.current) setSway(false) }, SWAY_INTRO_MS)
    return () => clearTimeout(id)
  }, [scanId])

  const { tiles, pins, floorW, floorH } = scene
  // One Tab stop for all pins: arrow keys move between them. The findings list holds the same findings.
  const [focusPin, setFocusPin] = useState(null)
  const reachable = pins.filter((p) => visible.has(p.id))
  const tabPin = [focusPin, selectedId, reachable[0]?.id].find((id) => reachable.some((p) => p.id === id))
  const onPinKey = (e, id) => {
    const i = reachable.findIndex((p) => p.id === id)
    const to = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: reachable.length - 1 }[e.key]
    if (to === undefined) return
    e.preventDefault()
    const next = reachable[(to + reachable.length) % reachable.length]
    sceneRef.current.querySelector(`[data-pin="${CSS.escape(next.id)}"]`)?.focus({ preventScroll: true })
  }
  const live = scanning && liveScene ? liveScene : null
  const selectedPin = pins.find((p) => p.id === selectedId)
  const selectedTile = selectedPin?.tileId

  // The camera leans towards the selection. Only a little: the floor is already fitted to its space, so a
  // larger move pushes its far side out of the stage.
  useEffect(() => {
    const v = view.current
    v.camT = selectedPin
      ? { x: (selectedPin.x - floorW / 2) * 0.12, y: (selectedPin.y - floorH / 2) * 0.12, z: 1.03 }
      : { x: 0, y: 0, z: 1 }
    if (reduced.current) v.cam = { ...v.camT }
  }, [selectedPin, floorW, floorH])

  // Wheel zoom needs a non-passive listener to stop the page from scrolling.
  useEffect(() => {
    const el = stageRef.current
    if (!el) return undefined
    const onWheel = (e) => {
      // On a page that scrolls (narrow windows), the wheel scrolls it; Ctrl or a pinch zooms the floor.
      if (!e.ctrlKey && document.documentElement.scrollHeight > window.innerHeight + 1) return
      e.preventDefault()
      view.current.zoom = Math.max(0.6, Math.min(1.8, view.current.zoom * (e.deltaY < 0 ? 1.08 : 0.92)))
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [])

  useRaf((now) => {
    const st = stageRef.current
    const sc = sceneRef.current
    if (!st || !sc) return
    const v = view.current
    // The sway amplitude eases in and out instead of snapping when sway toggles.
    amp.current += ((swayRef.current ? SWAY : 0) - amp.current) * (reduced.current ? 1 : 0.03)
    if (amp.current < 0.01) amp.current = 0
    const s = amp.current * Math.sin((now - t0.current) / 6500)
    const ease = reduced.current ? 1 : 0.08
    v.cam.x += (v.camT.x - v.cam.x) * ease
    v.cam.y += (v.camT.y - v.cam.y) * ease
    v.cam.z += (v.camT.z - v.cam.z) * ease
    const rot = (BASE_ROT + s + v.offset).toFixed(2)
    const { w, h, pin } = size.current
    const fit = fitFloor({ stageW: st.clientWidth, stageH: st.clientHeight, w, h, pin, narrow: window.innerWidth <= NARROW, wide: window.innerWidth > WIDE })
    const k = fit.k * v.cam.z * v.zoom
    const transform = `rotateX(58deg) rotateZ(${rot}deg) scale(${k.toFixed(3)}) translate3d(${(-v.cam.x).toFixed(1)}px, ${(-v.cam.y).toFixed(1)}px, 0)`
    // Nothing moved since the last frame: skip the write, so an idle canvas does no style work.
    const place = `${fit.x.toFixed(0)}px ${fit.y.toFixed(0)}px`
    if (transform + place === lastTransform.current) return
    lastTransform.current = transform + place
    sc.style.left = `${fit.x.toFixed(0)}px`
    sc.style.top = `${fit.y.toFixed(0)}px`
    sc.style.setProperty('--rot', `${rot}deg`)
    sc.style.transform = transform
  })

  const onPointerDown = (e) => {
    if (e.target.closest('button, .ag-overlay, .ag-viewctl, .ag-score')) return
    view.current.drag = { x: e.clientX, o: view.current.offset }
    stageRef.current.setPointerCapture(e.pointerId)
  }
  const onPointerMove = (e) => {
    const d = view.current.drag
    if (d) view.current.offset = d.o + (e.clientX - d.x) * 0.35
  }
  const onPointerUp = () => { view.current.drag = null }
  const onKeyDown = (e) => {
    if (e.target !== stageRef.current) return
    const v = view.current
    if (e.key === 'ArrowLeft') v.offset -= 6
    else if (e.key === 'ArrowRight') v.offset += 6
    else if (e.key === '+' || e.key === '=') v.zoom = Math.min(1.8, v.zoom * 1.1)
    else if (e.key === '-') v.zoom = Math.max(0.6, v.zoom * 0.9)
    else return
    e.preventDefault()
  }
  const resetView = () => {
    const v = view.current
    v.offset = 0
    v.zoom = 1
    v.camT = { x: 0, y: 0, z: 1 }
    if (reduced.current) v.cam = { x: 0, y: 0, z: 1 }
    onSelect(null)
  }

  const noScan = !result && !scanning && !error
  const loading = scanning
  const hovered = hoverId ? pins.find((p) => p.id === hoverId) : null
  const fl = live ? { w: live.floorW, h: live.floorH } : loading ? { w: 560, h: 270 } : { w: floorW, h: floorH }
  // What the frame loop fits into the stage: the floor on screen and its tallest pin.
  const tallest = live || loading ? 0 : Math.max(0, ...pins.map((p) => p.h))
  useEffect(() => { size.current = { w: fl.w, h: fl.h, pin: tallest } }, [fl.w, fl.h, tallest])
  const files = result?.files_analyzed ?? 0
  const filesWithFindings = tiles.length + scene.hiddenFiles
  const showPins = !loading && !error

  const notes = []
  if (scene.hiddenPins > 0) notes.push(`Showing the ${pins.length} most severe of ${scene.totalFindings} findings. +${scene.hiddenPins} more are in the queue.`)
  if (scene.cleanFiles > 0) notes.push(`+${scene.cleanFiles} analysed ${scene.cleanFiles === 1 ? 'file has' : 'files have'} no findings and ${scene.cleanFiles === 1 ? 'is' : 'are'} not drawn.`)

  const stageState = error ? 'error' : loading ? 'loading' : noScan ? 'empty' : 'full'

  return (
    <section
      ref={stageRef}
      className="ag-stage"
      data-state={stageState}
      tabIndex={0}
      role="group"
      aria-label="Scan canvas: floor plan of files with findings. Drag or use the arrow keys to turn it, plus and minus to zoom. Tab goes to the pins, and the arrow keys move between them."
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerUp}
      onKeyDown={onKeyDown}
    >
      <div
        ref={sceneRef}
        className="ag-scene"
        style={{ width: fl.w, height: fl.h, margin: `${-fl.h / 2}px 0 0 ${-fl.w / 2}px` }}
      >
        <div className="ag-floor" style={{ left: -40, top: -40, width: fl.w + 80, height: fl.h + 80 }} />
        {live && live.tiles.map((t) => {
          const hit = liveHits?.byPath?.[t.path]
          const box = { left: t.x, top: t.y, width: t.w, height: t.h }
          return (
            <div
              key={t.id}
              className={`ag-tile live${tilesDone.has(t.id) ? ' scanned' : ''}${hit ? ' hit' : ''}`}
              style={hit ? { ...box, '--sev': `var(--sev-${hit.worst})` } : box}
              data-file={t.path}
              title={hit ? `${t.path}: ${hit.count} so far, worst ${SEVERITY_LABEL[hit.worst]}` : t.path}
            />
          )
        })}
        {showPins && tiles.map((t) => (
          <div
            key={t.id}
            className={`ag-tile hit${tilesDone.has(t.id) ? ' scanned' : ''}${t.id === selectedTile ? ' focus' : ''}`}
            style={{ left: t.x, top: t.y, width: t.w, height: t.h, '--sev': `var(--sev-${t.worst})` }}
            data-file={t.path}
          >
            <span title={t.path}>{t.label}</span>
          </div>
        ))}
        {showPins && pins.map((p) => (
          <div key={`m-${p.id}`} className="ag-mark" style={{ left: p.x, top: p.y, '--sev': `var(--sev-${p.sev})` }} />
        ))}
        <div
          ref={planeRef}
          className={`ag-wall${livePlane == null ? '' : ' live'}`}
          style={{ width: fl.h, '--plane': livePlane == null ? undefined : (livePlane / 100) * fl.w }}
        />
        {showPins && pins.map((p) => {
          const on = visible.has(p.id)
          const rel = p.tileId
          return (
            <div
              key={p.id}
              className={`ag-pin${on ? ' on' : ''}${p.id === selectedId ? ' sel' : ''}${p.id === hoverId ? ' hov' : ''}`}
              style={{ '--x': `${p.x}px`, '--y': `${p.y}px`, '--h': `${p.h}px`, '--sev': `var(--sev-${p.sev})` }}
            >
              <i className="ag-stem" />
              <button
                type="button"
                className={`ag-cap s-${p.sev}`}
                data-pin={p.id}
                tabIndex={p.id === tabPin ? 0 : -1}
                onKeyDown={(e) => onPinKey(e, p.id)}
                aria-label={pinLabel(p.finding, p.sev, rel)}
                aria-current={p.id === selectedId ? 'true' : undefined}
                onClick={() => onSelect(p.id)}
                onMouseEnter={() => onHover(p.id)}
                onMouseLeave={() => onHover(null)}
                onFocus={() => { setFocusPin(p.id); onHover(p.id) }}
                onBlur={() => onHover(null)}
              >
                <i />
              </button>
            </div>
          )
        })}
      </div>

      <div className="ag-viewctl">
        <button type="button" className="ag-btn ag-btn--sm" aria-pressed={sway} onClick={() => { userSway.current = true; setSway((s) => !s) }}>
          {sway ? 'Hold view' : 'Auto sway'}
        </button>
        <button type="button" className="ag-btn ag-btn--sm ag-btn--ghost" onClick={resetView}>Reset view</button>
      </div>

      <div className="ag-phase ag-mono" role="status" aria-live="polite">
        {loading ? <span>Scanning{phase ? <>: <b>{phase}</b></> : null}</span> : null}
      </div>

      <div className="ag-hint">
        <div>
          {hovered
            ? `${SEVERITY_LABEL[hovered.sev]}: ${hovered.finding.issue_type}, ${hovered.tileId}:${hovered.finding.line_start}, ${Math.round((hovered.finding.confidence ?? 0) * 100)}% confidence`
            : DEFAULT_HINT}
        </div>
        {/* One short line while scanning: a longer note used to run down into the floor, and the running
            count of findings is already in the replay bar at the bottom left. */}
        {live && <div>{`Scanning ${live.total.toLocaleString()}${live.discovered > live.total ? ` of ${live.discovered.toLocaleString()}` : ''} ${live.discovered === 1 ? 'file' : 'files'}${live.discovered > live.total ? ' (the rest are binary, generated or too large)' : ''}. Which tile lights when is illustrative.`}</div>}
        {!live && notes.map((n) => <div key={n}>{n}</div>)}
        {result && !loading && !error && scene.totalFindings === 0 && incompleteTools(result).length === 0 && (
          <div>The floor is clear: {files} {files === 1 ? 'file' : 'files'} analysed, no findings.</div>
        )}
      </div>

      <div className="ag-legend" aria-label="Severity legend">
        {SEV_LEGEND.map((s) => (
          <span key={s}><i className={`ag-sq s-${s}`} />{SEVERITY_LABEL[s]}</span>
        ))}
      </div>

      {result && !loading && !error && (
        <div className="ag-titleblock ag-mono">
          <div>Target</div><div title={result.target_path}>{String(result.target_path).replace(/\\/g, '/')}</div>
          <div>Scan</div><div>{String(result.scan_id).slice(0, 8)}</div>
          <div>Files</div><div>{files} analysed, {filesWithFindings} with findings</div>
          <div>Duration</div><div>{(result.scan_duration_seconds ?? 0).toFixed(1)} s</div>
        </div>
      )}

      {(noScan || error) && (
        <div className="ag-overlay">
          {error ? (
            <div role="alert">
              <ScanErrorBody error={error} onRetry={onRun} as="h2" />
            </div>
          ) : (
            <div>
              <h2>No scan yet</h2>
              <p>
                {hosted
                  ? 'Choose a folder or enter a Git URL in the command bar, then run a scan. Code is scanned with static analysis only, never kept: uploaded folders are deleted after 30 minutes and cloned repositories right after the scan.'
                  : 'Set a target in the command bar and run a scan. The floor fills in with one tile per file that has findings.'}
              </p>
              <button type="button" className="ag-btn ag-btn--primary" onClick={onRun}>Run scan</button>
            </div>
          )}
        </div>
      )}
    </section>
  )
}
