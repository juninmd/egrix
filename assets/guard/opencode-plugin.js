// egrix guard for opencode: redacts credentials from what you send, from what
// the model sees and from tool output, and refuses tool calls that read
// credential files.
//
// Install: save as ~/.config/opencode/plugins/egrix-guard.js (every project)
// or .opencode/plugins/egrix-guard.js (one project). Needs `egrix` on PATH,
// or EGRIX_BIN pointing at it. Uses opencode's V1 plugin hooks.
//
// It fails closed: if egrix cannot run, the message or tool call fails with
// the reason instead of going through unchecked.

import { spawnSync } from "node:child_process"

const EGRIX = process.env.EGRIX_BIN || "egrix"

function ask(event) {
  const run = spawnSync(EGRIX, ["guard", "opencode"], { input: JSON.stringify(event), encoding: "utf8", timeout: 10000 })
  if (run.error || run.status !== 0) {
    throw new Error(`egrix guard failed: ${run.error ? run.error.message : run.stderr}`)
  }
  return JSON.parse(run.stdout || "{}")
}

// Rewrites the text parts in place. Returns egrix's message when it redacted something.
function redact(parts) {
  const text = parts.filter((p) => p && p.type === "text" && typeof p.text === "string" && p.text.length > 0)
  if (text.length === 0) return null
  const out = ask({ event: "redact", texts: text.map((p) => p.text) })
  ;(out.texts || []).forEach((t, i) => {
    text[i].text = t
  })
  return out.message || null
}

async function warn(client, message) {
  try {
    await client.tui.showToast({ body: { message, variant: "warning" } })
  } catch {
    console.warn(message)
  }
}

export const EgrixGuard = async ({ client }) => ({
  // A new user message: redact it before it is stored and sent.
  "chat.message": async (_input, output) => {
    const message = redact(output.parts)
    if (message) await warn(client, message)
  },
  // Every model call: redact the history that goes out, including older messages.
  "experimental.chat.messages.transform": async (_input, output) => {
    redact(output.messages.flatMap((m) => m.parts || []))
  },
  // Every tool call: refuse reads of .env files, private keys and cloud credentials.
  "tool.execute.before": async (input, output) => {
    const out = ask({ event: "tool", tool: input.tool, args: output.args })
    if (out.deny) throw new Error(out.deny)
  },
  // Every tool result: redact a credential the tool printed before the model reads it.
  "tool.execute.after": async (input, output) => {
    if (typeof output.output !== "string" || output.output.length === 0) return
    const out = ask({ event: "redact", tool: input.tool, texts: [output.output] })
    if (!out.message) return
    output.output = out.texts[0]
    await warn(client, out.message)
  },
})
