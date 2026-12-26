import { useEffect, useMemo, useRef, useState } from 'react'
import { Canvas, useThree } from '@react-three/fiber'
import { OrbitControls } from 'three/addons/controls/OrbitControls.js'
import { SEVERITIES, SEVERITY_LABEL } from '../../constants'
import { cssColorToHex, mixHex } from '../../lib/webgl'
import { useTheme } from '../../context/ThemeContext'

// Same job as the 2D shapes in the list: colour plus shape, so severity never rests on colour alone.
function Marker({ sev, color }) {
  const m = <meshBasicMaterial color={color} />
  if (sev === 'critical') return <mesh rotation={[0, Math.PI / 4, 0]}><octahedronGeometry args={[0.28]} />{m}</mesh>
  if (sev === 'high') return <mesh><boxGeometry args={[0.38, 0.38, 0.38]} />{m}</mesh>
  if (sev === 'medium') return <mesh><coneGeometry args={[0.28, 0.46, 3]} />{m}</mesh>
  if (sev === 'low') return <mesh rotation={[Math.PI / 2, 0, 0]}><torusGeometry args={[0.22, 0.07, 8, 20]} />{m}</mesh>
  return <mesh><sphereGeometry args={[0.2, 14, 10]} />{m}</mesh>
}

// Sides are the severity colour with a little of the floor mixed in, so edges show without lights: lighting
// shifted High towards Critical. Order of a box's faces in three: +x, -x, top, bottom, +z, -z.
const FLOOR_SHARE = [0.14, 0.14, 0, 0, 0.32, 0.32]

function Building({ cell, color, floor, ink, selected, onHover, onPick }) {
  return (
    <group position={[cell.x, 0, cell.z]}>
      <mesh
        position={[0, cell.h / 2, 0]}
        onPointerOver={(e) => { e.stopPropagation(); onHover(cell.path) }}
        onPointerOut={() => onHover(null)}
        onClick={(e) => { e.stopPropagation(); onPick(cell.path) }}
      >
        <boxGeometry args={[1, cell.h, 1]} />
        {FLOOR_SHARE.map((share, i) => <meshBasicMaterial key={i} attach={`material-${i}`} color={mixHex(color, floor, share)} />)}
      </mesh>
      {/* A band under the roof: at the foot, the buildings in front would hide it. */}
      {selected && <mesh position={[0, cell.h - 0.16, 0]}><boxGeometry args={[1.12, 0.14, 1.12]} /><meshBasicMaterial color={ink} /></mesh>}
      <group position={[0, cell.h + 0.4, 0]}><Marker sev={cell.worst} color={color} /></group>
    </group>
  )
}

/** Orbit controls from three itself. The scene is drawn on demand, so nothing animates on its own. */
function Controls({ extent }) {
  const { camera, gl, invalidate } = useThree()
  useEffect(() => {
    const c = new OrbitControls(camera, gl.domElement)
    c.enableDamping = false
    c.target.set(0, 2.5, 0)   // the middle of the tallest buildings, so none is cut off at the top
    c.maxPolarAngle = Math.PI / 2.05
    c.minDistance = 3
    c.maxDistance = extent * 4 + 12
    c.addEventListener('change', invalidate)
    c.update()
    return () => { c.removeEventListener('change', invalidate); c.dispose() }
  }, [camera, gl, invalidate, extent])
  return null
}

/** The Files map: a building per file with findings. Only real data; the list stays the full, keyboard-reachable view. */
export default function CodeCity({ city, selectedPath, onPick }) {
  const { theme } = useTheme()
  const [hover, setHover] = useState(null)
  const [lost, setLost] = useState(false)
  // A drag that ends on a building turns the map; it must not pick that building, however it moved.
  const press = useRef({ x: 0, y: 0, moved: false })
  const pick = (path) => { if (!press.current.moved) onPick(path) }
  const colors = useMemo(() => {
    const css = getComputedStyle(document.documentElement)
    return Object.fromEntries(SEVERITIES.map((s) => [s, cssColorToHex(css.getPropertyValue(`--sev-${s}`).trim())]))
    // The tokens differ per theme, so read them again when the theme changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [theme])
  const floor = useMemo(() => cssColorToHex(getComputedStyle(document.documentElement).getPropertyValue(theme === 'night' ? '--paper-2' : '--paper-3').trim(), '#cccccc'), [theme])  // eslint-disable-line react-hooks/exhaustive-deps
  const ink = useMemo(() => cssColorToHex(getComputedStyle(document.documentElement).getPropertyValue('--ink').trim(), '#222222'), [theme])  // eslint-disable-line react-hooks/exhaustive-deps
  const dist = city.extent * 1.0 + 15
  const tip = hover ? city.cells.find((c) => c.path === hover) : null

  if (lost) {
    return (
      <div className="ag-state" role="alert">
        <p>The browser stopped drawing the map. The list shows the same files.</p>
        <button type="button" className="ag-btn" onClick={() => setLost(false)}>Draw the map again</button>
      </div>
    )
  }

  return (
    <div
      className="ag-city"
      style={{ cursor: hover ? 'pointer' : 'grab' }}
      onPointerDownCapture={(e) => { press.current = { x: e.clientX, y: e.clientY, moved: false } }}
      onPointerMoveCapture={(e) => {
        const p = press.current
        if (e.buttons && Math.hypot(e.clientX - p.x, e.clientY - p.y) > 5) p.moved = true
      }}
    >
      <Canvas
        flat  /* no tone mapping: colours come out exactly as in the legend */
        frameloop="demand"
        dpr={[1, 2]}
        camera={{ position: [dist * 0.75, dist * 0.62, dist * 0.75], fov: 38, near: 0.1, far: 400 }}
        gl={{ antialias: true, alpha: true }}
        onCreated={({ gl }) => gl.domElement.addEventListener('webglcontextlost', () => setLost(true))}
        role="img"
        aria-label={`Map of ${city.cells.length} files with findings. Each building is a file; its height is the number of findings. The file list has the same information.`}
        onPointerMissed={() => setHover(null)}
      >
        <mesh rotation={[-Math.PI / 2, 0, 0]} position={[0, -0.01, 0]}>
          <planeGeometry args={[city.extent + 4, city.extent + 4]} />
          <meshBasicMaterial color={floor} />
        </mesh>
        {city.cells.map((cell) => (
          <Building key={cell.path} cell={cell} color={colors[cell.worst]} floor={floor} ink={ink} selected={cell.path === selectedPath} onHover={setHover} onPick={pick} />
        ))}
        <Controls extent={city.extent} />
      </Canvas>
      <div className="ag-city-tip ag-mono" aria-hidden="true">
        {tip ? `${tip.path}: ${tip.count} ${tip.count === 1 ? 'finding' : 'findings'}, worst ${SEVERITY_LABEL[tip.worst]}` : 'Drag to turn, scroll to zoom, click a building to open its findings.'}
      </div>
    </div>
  )
}
