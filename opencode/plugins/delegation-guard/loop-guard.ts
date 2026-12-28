export interface LoopGuardOptions {
  maxIdenticalConsecutive?: number;
  maxDuplicateReads?: number;
  maxConsecEditFails?: number;
  maxConsecToolErrors?: number;
  maxSameErrorStreak?: number;
  maxTrackedSessions?: number;
}

type SessionState = {
  lastSig: string;
  consecSameCount: number;
  readsBySig: Map<string, { path: string; count: number }>;
  editFailsByPath: Map<string, number>;
  consecToolErrors: number;
  lastErrKey: string;
  consecSameErrCount: number;
  lastFailedSig: string;
};

const EXEMPT_IDENTICAL = new Set([
  "subagent", "task", "question", "wait_agent", "wait", "sleep", "generate_image",
]);

function sidOf(e: any): string {
  return String(e?.sessionID ?? e?.sessionId ?? e?.session?.id ?? "");
}
function nameOf(e: any): string {
  return String(e?.tool ?? e?.name ?? "").toLowerCase();
}
function extractArgs(e: any): any {
  return e?.input && typeof e.input === "object" ? e.input : {};
}
function extractFilePath(inp: any): string {
  return String(inp?.path ?? inp?.filePath ?? "").trim();
}
function normalizeToolSig(name: string, inp: any): string {
  if (name === "shell" || name === "bash") {
    const cmd = String(inp?.command ?? "").trim().replace(/\s+/g, " ");
    if (!cmd) return "";
    return `shell:${cmd.slice(0, 240)}`;
  }
  if (name === "read") {
    const p = String(inp?.path ?? inp?.filePath ?? "").trim();
    if (!p) return "";
    return `read:${p}|${inp?.offset ?? ""}|${inp?.limit ?? ""}`;
  }
  if (name === "edit" || name === "multiedit" || name === "write" || name === "patch") {
    const p = String(inp?.path ?? inp?.filePath ?? "").trim();
    if (!p) return "";
    const parts: string[] = [];
    for (const k of ["oldString", "old_str", "newString", "new_str", "content", "patchText"]) {
      if (inp?.[k] != null) parts.push(`${k}:${String(inp[k]).slice(0, 160)}`);
    }
    if (parts.length === 0 && !p) return "";
    return `${name}:${p}|${parts.join("|")}`;
  }
  if (name === "grep" || name === "glob" || name === "search") {
    const pat = String(inp?.pattern ?? inp?.query ?? "").trim();
    if (!pat) return "";
    return `${name}:${pat.slice(0, 120)}|${String(inp?.path ?? "").trim()}`;
  }
  if (name === "webfetch" || name === "websearch") {
    const u = String(inp?.url ?? inp?.query ?? "").trim();
    if (!u) return "";
    return `${name}:${u.slice(0, 180)}`;
  }
  return "";
}
function isPolicyGuardError(errMsg: string): boolean {
  return errMsg.includes("[delegation-guard]") || errMsg.includes("[subagent-model-guard]") || errMsg.includes("[loop-guard]");
}
function classifyErrorBucket(errMsg: string): string {
  if (/econnreset|etimedout|socket|connection lost|network|502|503|504/i.test(errMsg)) return "transport";
  if (/working directory does not exist|enoent|file not found|no such file/i.test(errMsg)) return "not_found";
  if (/could not find oldstring|oldstring.*not found|multiple matches|not unique/i.test(errMsg)) return "edit_mismatch";
  if (/no tool named|invalid tool|unknown tool/i.test(errMsg)) return "bad_tool";
  return errMsg.trim().slice(0, 60).toLowerCase();
}

export function createLoopGuard(options?: LoopGuardOptions) {
  const maxIdenticalConsecutive = options?.maxIdenticalConsecutive ?? 3;
  const maxDuplicateReads = options?.maxDuplicateReads ?? 3;
  const maxConsecEditFails = options?.maxConsecEditFails ?? 2;
  const maxConsecToolErrors = options?.maxConsecToolErrors ?? 4;
  const maxSameErrorStreak = options?.maxSameErrorStreak ?? 3;
  const maxTrackedSessions = options?.maxTrackedSessions ?? 512;

  const sessions = new Map<string, SessionState>();
  function getSt(sid: string): SessionState {
    if (sessions.has(sid)) {
      const st = sessions.get(sid)!;
      sessions.delete(sid);
      sessions.set(sid, st);
      return st;
    }
    if (sessions.size >= maxTrackedSessions) {
      const first = sessions.keys().next().value;
      if (first !== undefined) sessions.delete(first);
    }
    const st: SessionState = {
      lastSig: "", consecSameCount: 0,
      readsBySig: new Map(), editFailsByPath: new Map(),
      consecToolErrors: 0, lastErrKey: "", consecSameErrCount: 0, lastFailedSig: "",
    };
    sessions.set(sid, st);
    return st;
  }

  function beforeTool(event: any): void {
    const sid = sidOf(event);
    if (!sid) return;
    const st = getSt(sid);
    const name = nameOf(event);
    const inp = extractArgs(event);
    const sig = normalizeToolSig(name, inp);

    // Rule D: consecutive tool error circuit breaker
    if (st.consecToolErrors >= maxConsecToolErrors || st.consecSameErrCount >= maxSameErrorStreak) {
      const allowRecovery =
        name === "question" ||
        (name === "read" && sig !== st.lastFailedSig && !st.lastErrKey.startsWith("read:"));
      if (!allowRecovery) {
        throw new Error(`[loop-guard] Arrêt de boucle d'erreurs : ${st.consecToolErrors} erreurs d'outil consécutives (dernière : ${st.lastErrKey || name}). Arrête de réessayer à l'aveugle : vérifie le répertoire/fichier réel, change d'approche ou signale le blocage.`);
      }
    }

    // Rule C: blind edit after consecutive failures
    if (name === "edit" || name === "multiedit" || name === "patch") {
      const fp = extractFilePath(inp);
      if (fp && (st.editFailsByPath.get(fp) ?? 0) >= maxConsecEditFails) {
        throw new Error(`[loop-guard] Boucle d'édition : ${name} a échoué ${st.editFailsByPath.get(fp)} fois de suite sur "${fp}" sans relecture. Appelle \`read\` sur la zone cible avant de réessayer.`);
      }
    }

    // Rule B: exact duplicate read
    if (name === "read" && sig) {
      const prev = st.readsBySig.get(sig)?.count ?? 0;
      if (prev + 1 >= maxDuplicateReads) {
        throw new Error(`[loop-guard] Lecture redondante : tu as déjà lu exactement cette tranche de "${extractFilePath(inp)}" ${prev} fois sans modification. Réutilise le contenu déjà en contexte au lieu de relire en boucle.`);
      }
    }

    // Rule A: identical consecutive tool calls
    if (!EXEMPT_IDENTICAL.has(name) && sig) {
      if (sig === st.lastSig) {
        if (st.consecSameCount + 1 >= maxIdenticalConsecutive) {
          throw new Error(`[loop-guard] Boucle détectée : tu répètes exactement le même appel \`${name}\` ${st.consecSameCount + 1} fois de suite. Arrête de tourner en rond : exploite le résultat déjà obtenu, change d'approche ou termine.`);
        }
        st.consecSameCount += 1;
      } else {
        st.lastSig = sig;
        st.consecSameCount = 1;
      }
    } else if (name) {
      st.lastSig = "";
      st.consecSameCount = 0;
    }
  }

  function afterTool(event: any): void {
    const sid = sidOf(event);
    if (!sid) return;
    const st = getSt(sid);
    const name = nameOf(event);
    const inp = extractArgs(event);
    const isErr = event?.status === "error" || Boolean(event?.error);
    let errMsg = "";
    if (typeof event?.error === "string") errMsg = event.error;
    else if (event?.error && typeof event.error === "object") errMsg = String(event.error.message ?? "");

    if (isErr) {
      if (isPolicyGuardError(errMsg)) return;
      st.consecToolErrors += 1;
      const bucket = classifyErrorBucket(errMsg || name);
      const errKey = `${name}:${bucket}`;
      if (errKey === st.lastErrKey) st.consecSameErrCount += 1;
      else { st.lastErrKey = errKey; st.consecSameErrCount = 1; }
      st.lastFailedSig = normalizeToolSig(name, inp);
      if (name === "edit" || name === "multiedit" || name === "patch") {
        const fp = extractFilePath(inp);
        if (fp) st.editFailsByPath.set(fp, (st.editFailsByPath.get(fp) ?? 0) + 1);
      }
    } else {
      st.consecToolErrors = 0;
      st.consecSameErrCount = 0;
      st.lastErrKey = "";
      st.lastFailedSig = "";
      if (name === "read") {
        const fp = extractFilePath(inp);
        if (fp) st.editFailsByPath.delete(fp);
        const sig = normalizeToolSig(name, inp);
        if (sig) {
          const prev = st.readsBySig.get(sig)?.count ?? 0;
          st.readsBySig.set(sig, { path: fp, count: prev + 1 });
        }
      } else if (name === "edit" || name === "multiedit" || name === "write" || name === "patch") {
        const fp = extractFilePath(inp);
        if (fp) {
          st.editFailsByPath.delete(fp);
          for (const [k, v] of st.readsBySig) {
            if (v.path === fp) st.readsBySig.delete(k);
          }
        }
      } else if (name === "shell" || name === "bash") {
        st.readsBySig.clear();
      }
    }
  }

  function onPrompt(sessionID: string): void {
    const sid = String(sessionID ?? "");
    if (!sid) return;
    const st = getSt(sid);
    st.consecSameCount = 0;
    st.lastSig = "";
    st.consecToolErrors = 0;
    st.consecSameErrCount = 0;
    st.lastErrKey = "";
    st.lastFailedSig = "";
    st.editFailsByPath.clear();
    st.readsBySig.clear();
  }

  function clear(): void {
    sessions.clear();
  }

  return { beforeTool, afterTool, onPrompt, clear };
}
