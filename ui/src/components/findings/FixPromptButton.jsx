import { useState } from 'react'
import { useToast } from '../../context/ToastContext'
import { useScan } from '../../context/ScanContext'
import { fetchFixPrompt } from '../../lib/api'

/**
 * Copy text that is still being fetched. The clipboard write starts inside the click (a ClipboardItem
 * fed by a promise), so browsers that demand a fresh click (Safari) still allow it; plain writeText
 * after the fetch is the fallback. Resolves true when copied, false when the browser refused.
 */
async function copyPending(textPromise) {
  if (typeof ClipboardItem !== 'undefined' && navigator.clipboard?.write) {
    try {
      const blob = textPromise.then((t) => new Blob([t], { type: 'text/plain' }))
      await navigator.clipboard.write([new ClipboardItem({ 'text/plain': blob })])
      return true
    } catch (err) {
      if (err?.name !== 'NotAllowedError' && err?.name !== 'TypeError') throw err
    }
  }
  const text = await textPromise
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

/** Copy the fix prompt: the code, the proof and the steps, for the user's own coding agent. */
export default function FixPromptButton({ finding, result, onBlocked, small = false, primary = true }) {
  const { token, options } = useScan()
  const { toast } = useToast()
  const [busy, setBusy] = useState(false)
  const copyPrompt = async () => {
    setBusy(true)
    onBlocked(null)
    const pending = fetchFixPrompt({ scanId: result?.scan_id, finding, privacy: options?.privacy }, token)
    try {
      if (await copyPending(pending)) {
        toast('Fix prompt copied. Paste it into your coding agent.')
      } else {
        onBlocked(await pending)
        toast('The browser blocked copying. The prompt is shown below to copy by hand.', 'err')
      }
    } catch (err) {
      toast(err?.message || 'Could not build the fix prompt', 'err')
    } finally {
      setBusy(false)
    }
  }
  return (
    <button type="button" className={`ag-btn${primary ? ' ag-btn--primary' : ''}${small ? ' ag-btn--sm' : ''}`} onClick={copyPrompt} disabled={busy} aria-describedby={small ? undefined : 'ag-fixprompt-note'}>
      {busy ? 'Building prompt…' : 'Copy fix prompt'}
    </button>
  )
}

/** Shown only when the browser refused to copy: the prompt, selected, ready to copy by hand. */
export function BlockedPrompt({ text }) {
  return (
    <label className="ag-blocked-prompt">
      <span>The browser did not allow copying. Select all and copy this prompt.</span>
      <textarea readOnly value={text} rows={10} onFocus={(e) => e.target.select()} ref={(el) => el?.select()} />
    </label>
  )
}
