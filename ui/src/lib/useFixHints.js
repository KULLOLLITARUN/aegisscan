import { useEffect, useState } from 'react'
import { fetchFixHints } from './api'

const cache = new Map()   // token -> table; the table never changes while the server runs

/** The CWE fix-direction table, loaded once. null until it arrives or if the server cannot give it. */
export function useFixHints(token) {
  const key = token || ''
  const [hints, setHints] = useState(cache.get(key) ?? null)
  useEffect(() => {
    if (cache.has(key)) return undefined
    let live = true
    fetchFixHints(token).then((h) => { cache.set(key, h); if (live) setHints(h) }).catch(() => {})
    return () => { live = false }
  }, [key, token])
  return hints
}
