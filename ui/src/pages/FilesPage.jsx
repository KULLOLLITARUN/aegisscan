import { Component, lazy, Suspense, useMemo, useRef, useState } from 'react'
import { useScan } from '../context/ScanContext'
import { SEVERITIES, SEVERITY_LABEL, normSeverity } from '../constants'
import { relPath, baseName, foldersOfRepeatedNames } from '../lib/paths'
import { sortFindings } from '../lib/scene'
import FindingTable from '../components/findings/FindingTable'
import FindingDialog from '../components/findings/FindingDialog'
import IncompleteNote from '../components/findings/IncompleteNote'
import { usePageGate } from '../components/findings/usePageGate'
import { buildCity } from '../lib/city'
import { webglAvailable } from '../lib/webgl'
import { prefersReducedMotion } from '../lib/useRaf'

// three.js loads only when the map is opened, so the dashboard's first load stays as small as before.
const CodeCity = lazy(() => import('../components/files/CodeCity'))

class MapBoundary extends Component {
  state = { failed: false }
  static getDerivedStateFromError() { return { failed: true } }
  render() {
    return this.state.failed
      ? <p className="ag-muted ag-pickhint" role="alert">The map could not be drawn here. The list shows the same files.</p>
      : this.props.children
  }
}

const topSeverity = (fs) => SEVERITIES.find((s) => fs.some((f) => normSeverity(f.severity) === s)) ?? 'info'

export default function FilesPage() {
  const { scanResult } = useScan()
  const [selectedFile, setSelectedFile] = useState(null)
  const [open, setOpen] = useState(null)
  const [view, setView] = useState('list')
  const canMap = useMemo(() => webglAvailable(), [])

  const files = useMemo(() => {
    const map = new Map()
    for (const f of scanResult?.findings ?? []) {
      const key = relPath(f.file_path || 'unknown', scanResult?.target_path)
      if (!map.has(key)) map.set(key, [])
      map.get(key).push(f)
    }
    return [...map.entries()].sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))
  }, [scanResult])

  const folders = useMemo(() => foldersOfRepeatedNames(files.map(([p]) => p)), [files])
  const city = useMemo(() => (view === 'map' ? buildCity(files, topSeverity) : null), [view, files])

  // Where the findings are not beside the map (narrow windows), bring them into view after a click on it.
  const pickedRef = useRef(null)
  const pickOnMap = (path) => {
    setSelectedFile(path)
    requestAnimationFrame(() => {
      const el = pickedRef.current
      if (el && el.getBoundingClientRect().top > window.innerHeight * 0.7) {
        el.scrollIntoView({ block: 'start', behavior: prefersReducedMotion() ? 'auto' : 'smooth' })
      }
    })
  }

  const gate = usePageGate('Files')
  if (gate) return gate

  const selected = files.find(([p]) => p === selectedFile)?.[1] ?? []

  const picked = (
    <section ref={pickedRef} aria-label="Findings in the selected file">
      {!selectedFile ? (
        <p className="ag-muted ag-pickhint">{view === 'map' ? 'Click a building, or pick a file in the list, to see its findings here.' : 'Pick a file on the left to list the findings in it.'}</p>
      ) : (
        <>
          <p className="ag-mono ag-pathline">{selectedFile}</p>
          <FindingTable
            findings={sortFindings(selected)}
            target={scanResult.target_path}
            selectedId={open?.id}
            onSelect={setOpen}
            showFile={false}
          />
        </>
      )}
    </section>
  )

  return (
    <div className="ag-pagebody">
      <header className="ag-pagehead">
        <h1>Files</h1>
        <p className="ag-muted">
          {files.length} {files.length === 1 ? 'file' : 'files'} with findings
          {scanResult.files_analyzed > files.length ? `, ${scanResult.files_analyzed - files.length} analysed files have none` : ''}
        </p>
      </header>

      <IncompleteNote result={scanResult} />

      <div className="ag-viewbar">
        <div className="ag-seg" role="group" aria-label="Files view">
          <button type="button" aria-pressed={view === 'list'} onClick={() => setView('list')}>List</button>
          <button type="button" aria-pressed={view === 'map'} onClick={() => setView('map')} disabled={!canMap} title={canMap ? undefined : 'This browser cannot draw the map (WebGL is off)'}>Map</button>
        </div>
        {!canMap && <span className="ag-muted ag-viewnote">The map needs WebGL, which is not available here.</span>}
      </div>

      {view === 'map' && city && (
        <div className="ag-mapsplit">
        <section className="ag-mapwrap" aria-label="Map of files with findings">
          <MapBoundary>
            <Suspense fallback={<p className="ag-muted ag-pickhint" role="status">Loading the map</p>}>
              <CodeCity city={city} selectedPath={selectedFile} onPick={pickOnMap} />
            </Suspense>
          </MapBoundary>
          <ul className="ag-maplegend" aria-label="Map key">
            <li>One building per file with findings. Height is the number of findings (tallest: {city.maxCount}). Footprints are equal; file size is not known.</li>
            <li>
              {SEVERITIES.map((s) => (
                <span key={s} className="ag-maplegend-item"><i className={`ag-sq s-${s}`} />{SEVERITY_LABEL[s]}</span>
              ))}
              {' '}Colour and the shape on top show the file's worst severity.
            </li>
            {city.hidden > 0 && <li>Showing the {city.cells.length} files with the most findings; {city.hidden} more are in the list.</li>}
            <li>The list has every file and works with the keyboard.</li>
          </ul>
        </section>
        {picked}
        </div>
      )}

      <div className={view === 'map' ? undefined : 'ag-split'}>
        <nav className="ag-filelist" aria-label="Files with findings">
          <div className="ag-filehead" aria-hidden="true"><span>File</span><span>Findings</span></div>
          <ul>
            {files.map(([path, fs]) => {
              const s = topSeverity(fs)
              return (
                <li key={path}>
                  <button
                    type="button"
                    className="ag-filerow"
                    aria-current={path === selectedFile ? 'true' : undefined}
                    onClick={() => setSelectedFile(path)}
                    title={path}
                  >
                    <i className={`ag-sq s-${s}`} />
                    <span className="visually-hidden">Worst severity {SEVERITY_LABEL[s]}, </span>
                    <span className="ag-mono ag-filename">
                      {baseName(path)}
                      {folders.has(path) && <small>{folders.get(path) ? `in ${folders.get(path)}` : 'in the scanned folder'}</small>}
                    </span>
                    <span className="ag-num">{fs.length}<span className="visually-hidden"> {fs.length === 1 ? 'finding' : 'findings'}</span></span>
                  </button>
                </li>
              )
            })}
          </ul>
        </nav>

        {view !== 'map' && picked}
      </div>

      {open && <FindingDialog finding={open} result={scanResult} onClose={() => setOpen(null)} />}
    </div>
  )
}
