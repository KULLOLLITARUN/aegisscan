import { useLocation } from 'react-router-dom'

/** First Tab stop: jumps over the command bar, the rail and the floor to the findings, or to the page. */
export default function SkipLink() {
  const onScan = useLocation().pathname === '/dashboard'
  const skip = (e) => {
    e.preventDefault()
    const el = document.querySelector(onScan ? '.ag-tabs [aria-selected="true"]' : '.ag-page')
    el?.focus()
    el?.scrollIntoView({ block: 'nearest' })
  }
  return <a className="ag-skip" href="#main" onClick={skip}>{onScan ? 'Skip to findings' : 'Skip to content'}</a>
}
