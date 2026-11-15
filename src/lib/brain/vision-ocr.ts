// Project Brain OS — Screenshot asset persistence + optional multimodal OCR.
 //
 // 1. The image is always persisted into the vault (Projects/<slug>/assets or Inbox/assets).
 // 2. S5: cloud OCR runs ONLY when the effective LLM backend is OpenAI — i.e.
 //    the user forced provider "openai", or "auto" resolved to OpenAI (no local
 //    Ollama). Choosing Ollama or offline keeps screenshots on the machine even
 //    when an OpenAI key is stored. BRAIN_DISABLE_CLOUD_OCR=1 disables it entirely.
 // 3. OCR output is untrusted text taken from the screen, so it is redacted
 //    with the same rules as typed captures before being returned.
 import { mkdir, writeFile } from "fs/promises";
 import path from "path";
 import { llmBridge } from "./llm-bridge";
 import { redactSecretsInText } from "./privacy-redactor";
 export interface VisionOcrResult {
   extractedText: string;
   visualSemanticDescription: string;
   /** Mime type of the persisted asset (the asset ledger records it). */
   mimeType: string;
   detectedError?: {
     error: string;
     rootCause: string;
     suggestedFix: string;
   };
   savedAssetPath: string;
   providerUsed: string;
 }
 const OCR_TIMEOUT_MS = 20_000;
 /** Parses "data:image/png;base64,..." (bare base64 accepted, defaults to png). */
 function splitImageUri(imageBase64: string): { ext: string; raw: string } {
   const match = imageBase64.match(/^data:image\/([a-zA-Z0-9+]+);base64,(.+)$/);
   if (match) {
     const ext = match[1] === "jpeg" ? "jpg" : match[1];
     return { ext, raw: match[2] };
   }
   return { ext: "png", raw: imageBase64 };
 }
 const redact = (text: string): string => redactSecretsInText(text).text;
 /** Returns cloud OCR credentials only when the user's chosen backend is OpenAI. */
 async function cloudOcrTarget(): Promise<{ key: string; base: string } | null> {
   if (process.env.BRAIN_DISABLE_CLOUD_OCR === "1") return null;
   const backend = await llmBridge.detectActiveBackend();
   if (backend.provider !== "openai") return null;
   const cfg = await llmBridge.runtimeConfig();
   if (!cfg.openaiKey) return null;
   return { key: cfg.openaiKey, base: cfg.openaiBase };
 }
 export async function processScreenshotAndOcr(params: {
   imageBase64: string;
   projectSlug: string;
   itemId: string;
   windowTitle?: string;
   fallbackText?: string;
 }): Promise<VisionOcrResult> {
   const { ext, raw } = splitImageUri(params.imageBase64);
   // 1. Persist the raw asset (relative vault path, same convention as filePath)
   const relativeDir = params.projectSlug
     ? `ProjectBrainVault/Projects/${params.projectSlug}/assets`
     : `ProjectBrainVault/Inbox/assets`;
   const absDir = path.join(process.cwd(), ...relativeDir.split("/"));
   await mkdir(absDir, { recursive: true });
   const safeItemId = params.itemId.replace(/[^a-zA-Z0-9]/g, "").slice(-12) || "cap";
   const filename = `${new Date().toISOString().replace(/[:.]/g, "-")}_${safeItemId}.${ext}`;
   await writeFile(path.join(absDir, filename), Buffer.from(raw, "base64"));
   const savedAssetPath = `${relativeDir}/${filename}`;
   // 2. Multimodal OCR — only when the user's effective backend is OpenAI
   const target = await cloudOcrTarget();
   if (target) {
     const model = process.env.BRAIN_VISION_MODEL || "gpt-4o-mini";
     try {
       const resp = await fetch(`${target.base.replace(/\/+$/, "")}/chat/completions`, {
         method: "POST",
         headers: {
           "Content-Type": "application/json",
           Authorization: `Bearer ${target.key}`,
         },
         body: JSON.stringify({
           model,
           response_format: { type: "json_object" },
           messages: [
             {
               role: "system",
               content:
                 "Extract all visible text/code from the screenshot as clean Markdown, provide a 1-sentence visualSemanticDescription for semantic screenshot search, and if a terminal/IDE error is visible, include detectedError {error, rootCause, suggestedFix}. Return strict JSON.",
             },
             {
               role: "user",
               content: [
                 { type: "text", text: `Active window: ${params.windowTitle || "Unknown"}` },
                 { type: "image_url", image_url: { url: `data:image/${ext};base64,${raw}` } },
               ],
             },
           ],
         }),
         signal: AbortSignal.timeout(OCR_TIMEOUT_MS),
       });
       if (resp.ok) {
         const json = (await resp.json()) as {
           choices?: Array<{ message?: { content?: string } }>;
         };
         const parsed = JSON.parse(json.choices?.[0]?.message?.content || "{}") as {
           extractedText?: string;
           visualSemanticDescription?: string;
           detectedError?: { error?: string; rootCause?: string; suggestedFix?: string };
         };
         const detected = parsed.detectedError;
         return {
           extractedText: redact(parsed.extractedText || params.fallbackText || ""),
           visualSemanticDescription: redact(
             parsed.visualSemanticDescription || `Screenshot from ${params.windowTitle || "workspace"}`
           ),
           detectedError:
             detected && detected.error
               ? {
                   error: redact(detected.error),
                   rootCause: redact(detected.rootCause ?? ""),
                   suggestedFix: redact(detected.suggestedFix ?? ""),
                 }
               : undefined,
           savedAssetPath,
           mimeType: `image/${ext}`,
           providerUsed: "openai-vision",
         };
       }
     } catch {
       // Network/timeout/parse failure — fall through to the local fallback
     }
   }
   // 3. Local fallback: asset stored, text falls back to the (already redacted) capture text
   return {
     extractedText: params.fallbackText || `Screenshot captured from ${params.windowTitle || "Desktop"}`,
     visualSemanticDescription: `Visual capture of ${params.windowTitle || "application window"}`,
     savedAssetPath,
     mimeType: `image/${ext}`,
     providerUsed: "local-asset-store",
   };
 }