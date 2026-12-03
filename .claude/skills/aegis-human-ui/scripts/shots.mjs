// Capture dashboard screenshots after a real scan, in both themes and at three widths.
// Usage: node shots.mjs <outdir> [port=8801]
// Needs Node 22+ (global WebSocket) and Edge or Chrome. Set EDGE to the browser path if needed.
// It clicks "Run scan" once, waits for the scan to finish, then resizes and toggles the theme.
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

const OUT = process.argv[2]
const PORT = process.argv[3] || '8801'
if (!OUT) { console.error('usage: node shots.mjs <outdir> [port]'); process.exit(2) }
fs.mkdirSync(OUT, { recursive: true })

const EDGE = process.env.EDGE || 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe'
const PROFILE = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-shots-'))
const DEBUG_PORT = 9333
// A browser left over from an earlier run that timed out would answer on this port and confuse the capture.
try {
  await fetch(`http://127.0.0.1:${DEBUG_PORT}/json`)
  console.error(`A browser is already listening on port ${DEBUG_PORT}. Close it (an earlier run may have been cut off) and try again.`)
  process.exit(3)
} catch { /* nothing listening, which is what we want */ }

const proc = spawn(EDGE, ['--headless=new', '--disable-gpu', '--hide-scrollbars',
  `--remote-debugging-port=${DEBUG_PORT}`, `--user-data-dir=${PROFILE}`, 'about:blank'], { stdio: 'ignore' })

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
let ws
let id = 0
const pending = new Map()

async function connect() {
  for (let i = 0; i < 40; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${DEBUG_PORT}/json`)).json()
      const page = list.find((t) => t.type === 'page')
      if (page) {
        ws = new WebSocket(page.webSocketDebuggerUrl)
        await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej })
        break
      }
    } catch { /* browser not ready yet */ }
    await sleep(500)
  }
  if (!ws) throw new Error('could not reach the browser')
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data)
    if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id) }
  }
}
// A reply that never comes (a screenshot can stall while the page animates) must not hang the whole run.
const send = (method, params = {}, ms = 20000) => new Promise((res, rej) => {
  const i = ++id
  const timer = setTimeout(() => { pending.delete(i); rej(new Error(`no reply to ${method} after ${ms} ms`)) }, ms)
  pending.set(i, (d) => { clearTimeout(timer); res(d) })
  ws.send(JSON.stringify({ id: i, method, params }))
})
const ev = async (expr) => (await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true })).result?.result?.value

async function shot(name, w, h) {
  await send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false })
  await sleep(1200)
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const r = await send('Page.captureScreenshot', { format: 'png' })
      fs.writeFileSync(path.join(OUT, `${name}.png`), Buffer.from(r.result.data, 'base64'))
      console.log('shot', name)
      return
    } catch (e) {
      console.log(`retry ${name} (${e.message})`)
      await send('Page.bringToFront', {}, 5000).catch(() => {})
    }
  }
  console.log('FAILED to capture', name)
}
const clickText = (selector, text) => ev(`(()=>{const e=[...document.querySelectorAll(${JSON.stringify(selector)})].find(x=>x.textContent.trim().startsWith(${JSON.stringify(text)})); if(!e) return 'none'; e.click(); return 'ok'})()`)

async function main() {
  await connect()
  await send('Page.enable')
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false })
  await send('Page.navigate', { url: `http://127.0.0.1:${PORT}/dashboard` })
  await sleep(3000)
  console.log('target:', await ev(`document.querySelector('#ag-target')?.value`))
  console.log('run:', await clickText('button', 'Run scan'))
  let status = ''
  for (let i = 0; i < 200; i++) {
    await sleep(3000)
    status = await ev(`document.querySelector('.ag-status')?.textContent`)
    if (status && (status.includes('ready') || status.includes('failed'))) break
  }
  console.log('final status:', status)
  await sleep(2500)

  await clickText('.ag-seg button', 'Night')
  await shot('night_1440', 1440, 900)
  await shot('night_1100', 1100, 900)
  await shot('night_760', 760, 1100)
  await clickText('.ag-seg button', 'Day')
  await sleep(800)
  await shot('day_1440', 1440, 900)
  await shot('day_1100', 1100, 900)
  await shot('day_760', 760, 1100)

  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false })
  await clickText('[role=tab]', 'Findings')
  await sleep(1500)
  await shot('findings', 1440, 900)
  // open the first finding row to show the Evidence tab
  await ev(`(()=>{const p=document.querySelector('[role=tabpanel]:not([hidden])'); const r=p&&p.querySelector('.ag-qrow'); if(r) r.click()})()`)
  await sleep(1200)
  await shot('evidence', 1440, 900)
  await clickText('[role=tab]', 'Activity')
  await sleep(800)
  await shot('activity', 1440, 900)

  // Privacy check: the dashboard should load nothing from another origin, and its own fonts should be in use.
  const external = await ev(`performance.getEntriesByType('resource').map(e=>e.name).filter(n=>!n.startsWith(location.origin))`)
  console.log('requests to other origins:', JSON.stringify(external))
  console.log('fonts loaded:', await ev(`[...document.fonts].filter(f=>f.status==='loaded').map(f=>f.family+' '+f.weight).join(', ')`))
}

try { await main() } finally {
  try { ws?.close() } catch { /* already closed */ }
  proc.kill()
  // The browser can hold files for a moment after it is killed, so retry and never fail the run on this.
  for (let i = 0; i < 5; i++) {
    await sleep(1000)
    try { fs.rmSync(PROFILE, { recursive: true, force: true }); break } catch { /* still locked */ }
  }
  if (fs.existsSync(PROFILE)) console.log(`note: could not remove the temporary profile ${PROFILE}; delete it by hand`)
}
process.exit(0)
