import { readFileSync, statSync } from "node:fs"

export interface JsonFileCache {
  load(filePath: string): any
  clear(): void
}

export function createJsonFileCache(opts?: { ttlMs?: number; verifyStat?: boolean }): JsonFileCache {
  const ttlMs = opts?.ttlMs ?? 0
  const verifyStat = opts?.verifyStat === true
  let path = ""
  let mtimeMs = -1
  let size = -1
  let ino = -1
  let loadedAt = 0
  let value: any = null

  const clear = () => {
    path = ""
    mtimeMs = -1
    size = -1
    ino = -1
    loadedAt = 0
    value = null
  }

  return {
    clear,
    load(filePath: string): any {
      if (!filePath) return null
      try {
        const now = ttlMs > 0 ? Date.now() : 0
        const st = statSync(filePath)
        const fresh = ttlMs <= 0 || now - loadedAt < ttlMs
        if (filePath === path && st.mtimeMs === mtimeMs && st.size === size && st.ino === ino && value !== null && fresh) {
          return value
        }
        const parsed = JSON.parse(readFileSync(filePath, "utf8"))
        if (verifyStat) {
          let stAfter = st
          try {
            stAfter = statSync(filePath)
          } catch {
            /* keep pre-read stat if file vanished mid-read */
          }
          if (stAfter.mtimeMs !== st.mtimeMs || stAfter.size !== st.size || stAfter.ino !== st.ino) {
            clear()
            return parsed
          }
          path = filePath
          mtimeMs = stAfter.mtimeMs
          size = stAfter.size
          ino = stAfter.ino
          loadedAt = now
          value = parsed
          return parsed
        }
        path = filePath
        mtimeMs = st.mtimeMs
        size = st.size
        ino = st.ino
        loadedAt = now
        value = parsed
        return parsed
      } catch {
        return null
      }
    },
  }
}
