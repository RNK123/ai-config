export const IMAGE_IN_FLIGHT_TTL_MS = 180_000;

export interface GenerateImageCallInfo {
  basePath: string;
  signature: string;
}

export interface ImageBackgroundNotice {
  jobID: string;
  state: string;
  basePath: string;
  createdAt: number;
}

export function normalizeImageBasePath(rawPath: unknown): string {
  if (typeof rawPath !== "string") return "__default__";
  const trimmed = rawPath.trim();
  if (trimmed === "") return "__default__";
  return trimmed.replace(/\.(png|jpg|jpeg|webp|gif|svg|avif|heic|heif|bmp|tif|tiff)$/i, "");
}

export function canonicalizeImageSignature(raw: string): string {
  return raw.replace(/\s+/g, " ").trim();
}

export function extractGenerateImageCall(toolName: string, input: any): GenerateImageCallInfo | null {
  if (!input || typeof input !== "object") return null;

  if (toolName === "generate_image") {
    const basePath = normalizeImageBasePath(input.path);
    const signature = canonicalizeImageSignature(
      JSON.stringify({
        prompt: typeof input.prompt === "string" ? input.prompt.trim() : "",
        images: Array.isArray(input.images) ? input.images : [],
        model: typeof input.model === "string" ? input.model.trim() : "",
        basePath,
      })
    );
    return { basePath, signature };
  }

  if (toolName === "execute") {
    if (typeof input.code !== "string") return null;
    if (!/\bgenerate_image\s*\(/.test(input.code)) return null;

    const pathMatch = input.code.match(
      /\bpath\s*:\s*(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^'\\]*(?:\\.[^'\\]*)*)'|`([^`\\]*(?:\\.[^`\\]*)*)`)/
    );
    const rawPath = pathMatch ? pathMatch[1] ?? pathMatch[2] ?? pathMatch[3] : undefined;
    const basePath = normalizeImageBasePath(rawPath);
    const signature = canonicalizeImageSignature(input.code);
    return { basePath, signature };
  }

  return null;
}

export function extractStartedImageJobID(event: any): string {
  const regex = /Image job\s+(image_[A-Za-z0-9_-]+)\s+started in the background/i;
  const candidates: string[] = [];

  if (typeof event?.output === "string") candidates.push(event.output);
  if (typeof event?.result === "string") candidates.push(event.result);

  const contentSources = [event?.content, event?.state?.content, event?.output?.content];
  for (const source of contentSources) {
    if (Array.isArray(source)) {
      for (const entry of source) {
        if (entry && typeof entry === "object" && typeof entry.text === "string") {
          candidates.push(entry.text);
        }
      }
    }
  }

  for (const candidate of candidates) {
    const match = candidate.match(regex);
    if (match?.[1]) return match[1];
  }

  return "";
}

export function collectImageBackgroundNotices(messages: unknown): ImageBackgroundNotice[] {
  if (!Array.isArray(messages)) return [];

  const notices: ImageBackgroundNotice[] = [];

  for (const msg of messages) {
    if (!msg || typeof msg !== "object") continue;

    const metadata = (msg as any).metadata;
    const text = typeof (msg as any).text === "string" ? (msg as any).text : "";

    const isGenerateImageSource = metadata?.source === "generate_image";
    const hasImageBackgroundResult = /<background-result\b[^>]*\bkind\s*=\s*["']image["'][^>]*>/i.test(text);

    if (!isGenerateImageSource && !hasImageBackgroundResult) continue;

    let jobID = "";
    if (typeof metadata?.jobID === "string") jobID = metadata.jobID;
    else {
      const idMatch = text.match(/\bid\s*=\s*"([^"]+)"/i);
      if (idMatch?.[1]) jobID = idMatch[1];
    }

    let state = "";
    if (typeof metadata?.state === "string") state = metadata.state.toLowerCase();
    else {
      const stateMatch = text.match(/\bstate\s*=\s*"([^"]+)"/i);
      if (stateMatch?.[1]) state = stateMatch[1].toLowerCase();
    }

    const basePath = normalizeImageBasePath(metadata?.path);
    const createdAt = typeof (msg as any).time?.created === "number" ? (msg as any).time.created : 0;

    notices.push({ jobID, state, basePath, createdAt });
  }

  return notices;
}
