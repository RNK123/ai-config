// Shared runtime state for the refusal-fallback plugin.
//
// OpenCode can load a local plugin several times per process (once per
// location / reload). All instances share this one state object via
// globalThis so that duplicate instances never double-trigger and always
// observe the same in-flight / pending / processed markers.

const KEY = Symbol.for("opencode.refusal-fallback")

function freshState() {
  return {
    // assistant message ids already handled (bounded, oldest dropped first)
    processed: new Set(),
    // session ids currently being processed by an instance (in-flight guard)
    busy: new Set(),
    // sessionID -> { originalModel, currentIndex, attempted, sentMessageID, ... }
    pending: new Map(),
    // debug switch injected by the active plugin instance
    debug: false,
  }
}

export function sharedState() {
  let state = globalThis[KEY]
  if (!state || typeof state !== "object") {
    state = freshState()
    globalThis[KEY] = state
  }
  // Repair shape if an older/foreign object was installed.
  if (!(state.processed instanceof Set)) state.processed = new Set()
  if (!(state.busy instanceof Set)) state.busy = new Set()
  if (!(state.pending instanceof Map)) state.pending = new Map()
  return state
}

// Processed message ids are scoped by session: assistant message ids are not
// guaranteed to be unique across sessions, so a bare messageID would suppress
// an unrelated session's refusal on a duplicate id.
function processedKey(messageID, sessionID) {
  if (!messageID) return ''
  return typeof sessionID === 'string' && sessionID ? `${sessionID}:${messageID}` : messageID
}

export function markProcessed(state, messageID, cap = 500, sessionID = '') {
  const key = processedKey(messageID, sessionID)
  if (!key) return
  state.processed.add(key)
  while (state.processed.size > cap) {
    const first = state.processed.values().next().value
    state.processed.delete(first)
  }
}

export function isProcessed(state, messageID, sessionID = '') {
  const key = processedKey(messageID, sessionID)
  return Boolean(key && state.processed.has(key))
}

export function prunePending(state, now = Date.now(), ttlMs = 30 * 60_000, cap = 200) {
  if (!(state?.pending instanceof Map)) return
  for (const [sid, entry] of state.pending) {
    const createdAt = typeof entry?.createdAt === "number" ? entry.createdAt : 0
    if (createdAt && now - createdAt > ttlMs) state.pending.delete(sid)
  }
  while (state.pending.size > cap) {
    const oldest = state.pending.keys().next().value
    if (oldest === undefined) break
    state.pending.delete(oldest)
  }
}
