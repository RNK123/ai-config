// Desktop notifications for OpenCode on Linux (KDE/GNOME via notify-send).
//
// - session.idle          -> top-level session finished a turn
// - permission.asked      -> OpenCode waits for your approval (sticky notification)
// - session.execution.failed -> a top-level turn failed
//
// Subagent sessions stay silent for idle/failed; permission.asked always
// notifies because approval blocks execution until the user responds.
import { execFile } from "node:child_process"
import { basename } from "node:path"
import { promisify } from "node:util"

const run = promisify(execFile)

const clip = (text: string, max = 160) => {
  const clean = String(text ?? "").replace(/\s+/g, " ").trim()
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean
}

// T3 Code spawns hidden auxiliary OpenCode sessions (e.g. "T3 Code generateThreadTitle")
// that have no user-visible prompt to approve or inspect.
const isBackgroundT3Helper = (title: unknown): boolean =>
  typeof title === "string" && /^T3 Code\b/.test(title.trim())

export default {
  id: "desktop-notify",
  setup(ctx: any) {
    if (process.env.OPENCODE_HEADLESS_WORKER === "1") return {}
    const dir: string | undefined = ctx.location?.directory
    const recent = new Map<string, number>()
    let unavailable = false

    async function notify(
      title: string,
      body: string,
      urgency: "low" | "normal" | "critical" = "normal",
      expire = 8000,
    ) {
      if (unavailable) return
      try {
        await run(
          "notify-send",
          [
            "-a",
            "OpenCode",
            "-u",
            urgency,
            "-t",
            String(expire),
            "-i",
            "utilities-terminal",
            "--",
            title,
            body,
          ],
          { timeout: 5000, windowsHide: true },
        )
      } catch (error) {
        if ((error as NodeJS.ErrnoException)?.code === "ENOENT") {
          unavailable = true
          console.error("[desktop-notify] notify-send unavailable:", error)
        } else {
          console.warn("[desktop-notify] notify-send failed:", error)
        }
      }
    }

    async function sessionInfo(sessionID: string, timeoutMs = 2000) {
      let timer: ReturnType<typeof setTimeout> | undefined
      try {
        const result = await Promise.race([
          ctx.session.get({ sessionID }),
          new Promise<never>((_, reject) => {
            timer = setTimeout(() => reject(new Error("session lookup timeout")), timeoutMs)
            ;(timer as any)?.unref?.()
          }),
        ])
        return result?.data ?? result
      } catch {
        return undefined
      } finally {
        if (timer !== undefined) clearTimeout(timer)
      }
    }

    // Drop duplicate events for the same key inside a short window.
    const RECENT_MAX = 200
    function once(key: string, window = 3000) {
      const now = Date.now()
      const prev = recent.get(key)
      if (prev !== undefined && now - prev < window) return false
      recent.delete(key)
      recent.set(key, now)
      if (recent.size > RECENT_MAX) {
        for (const [k, t] of recent) {
          if (now - t > 60_000) recent.delete(k)
        }
        while (recent.size > RECENT_MAX) {
          const oldest = recent.keys().next().value
          if (oldest === undefined) break
          recent.delete(oldest)
        }
      }
      return true
    }

    const controller = new AbortController()

    void (async () => {
      try {
        for await (const event of ctx.event.subscribe({
          types: ["session.idle", "permission.asked", "session.execution.failed"],
          signal: controller.signal,
        })) {
          try {
            if (!event || typeof event !== "object") continue
            // One plugin instance runs per location; ignore other locations' sessions.
            if (dir && event.location?.directory && event.location.directory !== dir) continue
            const data = event.data
            if (!data || typeof data !== "object") continue

            if (event.type === "session.idle") {
              const sessionID = typeof data.sessionID === "string" ? data.sessionID : ""
              if (!sessionID) continue
              const session = await sessionInfo(sessionID)
              if (!session || session.parentID || isBackgroundT3Helper(session.title)) continue
              if (!once(`idle:${sessionID}`)) continue
              await notify(
                "OpenCode — tâche terminée",
                clip(`${session.title ?? sessionID}${dir ? ` · ${basename(dir)}` : ""}`),
              )
              continue
            }

            if (event.type === "permission.asked") {
              const reqID = typeof data.id === "string" ? data.id : ""
              if (!reqID) continue
              const sessionID = typeof data.sessionID === "string" ? data.sessionID : ""
              const session = sessionID ? await sessionInfo(sessionID) : undefined
              if (isBackgroundT3Helper(session?.title)) continue
              if (!once(`ask:${reqID}`)) continue
              const resources = Array.isArray(data.resources) ? data.resources : []
              const what = [data.action, ...resources].filter(Boolean).join(" ")
              await notify(
                "OpenCode — approbation requise",
                clip(`${session?.title ?? "Session"} : ${what || "action en attente"}`),
                "critical",
                0,
              )
              continue
            }

            if (event.type === "session.execution.failed") {
              const sessionID = typeof data.sessionID === "string" ? data.sessionID : ""
              if (!sessionID) continue
              const session = await sessionInfo(sessionID)
              if (session?.parentID || isBackgroundT3Helper(session?.title)) continue
              if (!once(`fail:${sessionID}`)) continue
              await notify(
                "OpenCode — échec",
                clip(`${session?.title ?? sessionID} : ${data.error?.message ?? "erreur"}`),
                "critical",
              )
            }
          } catch (eventError) {
            console.warn("[desktop-notify] malformed event ignored:", eventError)
            continue
          }
        }
      } catch (error) {
        if (!controller.signal.aborted) console.error("[desktop-notify] event stream ended:", error)
      }
    })()

    return () => controller.abort()
  },
}
