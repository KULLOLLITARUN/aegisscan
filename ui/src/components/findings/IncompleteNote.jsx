import { incompleteTools } from '../../lib/verdict'

const listed = new Intl.ListFormat('en')

/**
 * Says that tools did not run or did not finish, so an empty result is not read as a clean one.
 * `short` names the tools only (for the score block); otherwise each tool is listed with its reason.
 */
export default function IncompleteNote({ result, short = false }) {
  const tools = incompleteTools(result)
  if (!tools.length) return null
  return (
    <div className="ag-incomplete" role="note">
      <b>Incomplete scan</b>
      {short
        ? <p>No full result from {listed.format(tools.map(([tool]) => tool))}. Findings may be missing.</p>
        : (
          <>
            <ul>{tools.map(([tool, reason]) => <li key={tool}>{tool}: {reason}</li>)}</ul>
            <p>Findings from {tools.length === 1 ? 'this tool' : 'these tools'} may be missing.</p>
          </>
        )}
    </div>
  )
}
