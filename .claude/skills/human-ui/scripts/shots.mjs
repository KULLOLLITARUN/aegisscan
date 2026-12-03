// Screenshot a running web app in headless Edge or Chrome, driven by a small list of steps.
//
// Usage:
//   node shots.mjs --base http://127.0.0.1:8801 --out ./shots [--actions steps.json] [--widths 1440,1100,760]
//
// Without --actions it opens the base address and takes one screenshot per width.
// With --actions it runs the steps in order. Needs Node 22+ (built-in WebSocket) and Edge or Chrome.
// Set BROWSER to the browser path if it is not at a default Windows, macOS or Linux location.
//
// Steps (a JSON array; relative addresses are joined to --base):
//   {"goto": "/dashboard"}
//   {"sleep": 1500}
//   {"click": {"selector": "button", "text": "Run scan"}}      text matches the start of the element text
//   {"waitFor": {"selector": ".status", "textIncludes": ["ready", "failed"], "timeoutS": 300}}
//   {"setAttr": {"attr": "data-theme", "value": "night"}}       set an attribute on <html>
//   {"colorScheme": "dark"}                                       emulate prefers-color-scheme (dark, light)
//   {"viewport": {"width": 1440, "height": 900}}
//   {"shot": "name", "width": 1440, "height": 900}              width and height are optional
//   {"eval": "document.title"}                                    run JS in the page and print the result
//
// At the end it prints any request to another origin and the fonts that loaded, as a privacy check.
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`)
  return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback
}
const BASE = arg('base', '').replace(/\/+$/, '')
const OUT = arg('out', '')
const ACTIONS = arg('actions', '')
const WIDTHS = arg('widths', '1440,1100,760').split(',').map(Number).filter(Boolean)
if (!BASE || !OUT) { console.error('usage: node shots.mjs --base <url> --out <dir> [--actions steps.json] [--widths 1440,1100,760]'); process.exit(2) }
fs.mkdirSync(OUT, { recursive: true })

function findBrowser() {
  const candidates = [
    process.env.BROWSER,
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
    '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge',
  ].filter(Boolean)
  return candidates.find((p) => fs.existsSync(p))
}
const BROWSER = findBrowser()
if (!BROWSER) { console.error('No Edge or Chrome found. Set BROWSER to its path.'); process.exit(2) }

const DEBUG_PORT = Number(arg('debug-port', '9333'))
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// A browser left over from an earlier run that was cut off would answer on this port and confuse the capture.
try {
  await fetch(`http://127.0.0.1:${DEBUG_PORT}/json`)
  console.error(`A browser is already listening on port ${DEBUG_PORT}. Close it (an earlier run may have been cut off) and try again.`)
  process.exit(3)
} catch { /* nothing listening, which is what we want */ }

const PROFILE = fs.mkdtempSync(path.join(os.tmpdir(), 'human-ui-shots-'))
const proc = spawn(BROWSER, ['--headless=new', '--disable-gpu', '--hide-scrollbars',
  `--remote-debugging-port=${DEBUG_PORT}`, `--user-data-dir=${PROFILE}`, 'about:blank'], { stdio: 'ignore' })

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
const url = (u) => (/^https?:/.test(u) ? u : BASE + (u.startsWith('/') ? u : `/${u}`))

let viewport = { width: 1440, height: 900 }
async function setViewport(width, height) {
  viewport = { width: width || viewport.width, height: height || viewport.height }
  await send('Emulation.setDeviceMetricsOverride', { ...viewport, deviceScaleFactor: 1, mobile: false })
}

async function shot(name, width, height) {
  await setViewport(width, height)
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

const clickJs = ({ selector, text }) => `(()=>{const els=[...document.querySelectorAll(${JSON.stringify(selector)})];
  const e=${text === undefined ? 'els[0]' : `els.find(x=>x.textContent.trim().startsWith(${JSON.stringify(text)}))`};
  if(!e) return 'none'; e.click(); return 'ok'})()`

async function run(step) {
  if (step.goto !== undefined) { await send('Page.navigate', { url: url(step.goto) }); await sleep(2500) }
  else if (step.sleep !== undefined) await sleep(step.sleep)
  else if (step.click) console.log('click', JSON.stringify(step.click), '->', await ev(clickJs(step.click)))
  else if (step.waitFor) {
    const { selector, textIncludes = [], timeoutS = 120 } = step.waitFor
    const until = Date.now() + timeoutS * 1000
    let text = ''
    while (Date.now() < until) {
      await sleep(2000)
      text = (await ev(`document.querySelector(${JSON.stringify(selector)})?.textContent ?? ''`)) || ''
      if (!textIncludes.length || textIncludes.some((t) => text.includes(t))) break
    }
    console.log('waitFor ->', JSON.stringify(text))
  }
  else if (step.setAttr) { await ev(`document.documentElement.setAttribute(${JSON.stringify(step.setAttr.attr)}, ${JSON.stringify(step.setAttr.value)})`); await sleep(600) }
  else if (step.colorScheme) { await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: step.colorScheme }] }); await sleep(600) }
  else if (step.viewport) await setViewport(step.viewport.width, step.viewport.height)
  else if (step.shot) await shot(step.shot, step.width, step.height)
  else if (step.eval) console.log('eval ->', JSON.stringify(await ev(step.eval)))
  else console.log('unknown step', JSON.stringify(step))
}

async function main() {
  await connect()
  await send('Page.enable')
  await setViewport(1440, 900)
  let steps
  if (ACTIONS) steps = JSON.parse(fs.readFileSync(ACTIONS, 'utf8'))
  else steps = [{ goto: '/' }, ...WIDTHS.map((w) => ({ shot: `w${w}`, width: w, height: w < 900 ? 1100 : 900 }))]
  for (const step of steps) await run(step)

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
