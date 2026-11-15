// Project Brain OS — Runtime LLM Backend Configuration API
 //
 // GET  /api/llm-backend  -> effective backend + masked config echo
 // POST /api/llm-backend  -> validate + save, invalidate bridge memos, probe
 //
 // S1 hardening:
 //   - POST is owner-only once accounts exist.
 //   - Changing a provider base URL while a key for that provider is stored
 //     (settings or env) requires re-entering the key in the SAME request.
 //     Otherwise the probe would send the stored key as a Bearer header to
 //     whatever URL was just saved (API key exfiltration).
 //   - Saving a base URL equal to the current effective value is a no-op.
 import { randomBytes } from "crypto";
 import { NextRequest, NextResponse } from "next/server";
 import { apiGuard } from "@/lib/auth";
 import { ensureSeedDataOnce } from "@/lib/brain/seed";
 import {
   CLEAR_SENTINEL,
   maskSecret,
   readSettings,
   writeSettings,
   type SettingKey,
 } from "@/lib/brain/settings";
 import { getDedupWindowHours } from "@/lib/brain/dedup";
 import { llmBridge, PROVIDERS, type ProviderChoice } from "@/lib/brain/llm-bridge";
 export const dynamic = "force-dynamic";
 const SECRET_KEYS: SettingKey[] = ["openai_api_key", "anthropic_api_key", "gemini_api_key", "agent_ingest_token"];
 const URL_KEYS: SettingKey[] = ["ollama_url", "openai_base_url", "anthropic_base_url", "gemini_base_url"];
 const DEFAULT_OPENAI_BASE = "https://api.openai.com/v1";
 const DEFAULT_ANTHROPIC_BASE = "https://api.anthropic.com";
 const DEFAULT_GEMINI_BASE = "https://generativelanguage.googleapis.com";
 interface BaseUrlKeyPair {
   urlKey: SettingKey;
   secretKey: SettingKey;
   envUrl: () => string;
   fallback: string;
 }
 /** Provider base URLs that receive an API key on every call/probe. */
 const KEYED_BASE_URLS: BaseUrlKeyPair[] = [
   { urlKey: "openai_base_url", secretKey: "openai_api_key", envUrl: () => process.env.OPENAI_BASE_URL || "", fallback: DEFAULT_OPENAI_BASE },
   { urlKey: "anthropic_base_url", secretKey: "anthropic_api_key", envUrl: () => process.env.ANTHROPIC_BASE_URL || "", fallback: DEFAULT_ANTHROPIC_BASE },
   { urlKey: "gemini_base_url", secretKey: "gemini_api_key", envUrl: () => process.env.GEMINI_BASE_URL || "", fallback: DEFAULT_GEMINI_BASE },
 ];
 const normalizeBase = (url: string) => url.trim().replace(/\/+$/, "");
 function secretShape(storedValue: string, envValue: string) {
   const effective = storedValue || envValue;
   return {
     configured: Boolean(effective),
     masked: maskSecret(effective),
     source: storedValue ? "settings" : envValue ? "env" : "none",
   };
 }
 function envKey(k: SettingKey): string {
   switch (k) {
     case "openai_api_key": return process.env.OPENAI_API_KEY || "";
     case "anthropic_api_key": return process.env.ANTHROPIC_API_KEY || "";
     case "gemini_api_key": return process.env.GEMINI_API_KEY || "";
     case "agent_ingest_token": return process.env.BRAIN_INGEST_TOKEN || "";
     default: return "";
   }
 }
 export async function GET(req: NextRequest) {
   try {
     const gate = await apiGuard(req, { mutation: false });
     if (!gate.ok) return NextResponse.json({ error: gate.error }, { status: gate.status });
     await ensureSeedDataOnce();
     const stored = await readSettings();
     const backend = await llmBridge.detectActiveBackend();
     return NextResponse.json({
       effective_backend: backend,
       config: {
         provider: stored.llm_provider || "auto",
         ollama_url: stored.ollama_url || process.env.OLLAMA_URL || "http://127.0.0.1:11434",
         ollama_model: stored.ollama_model || process.env.OLLAMA_MODEL || "llama3.2",
         openai_api_key: secretShape(stored.openai_api_key || "", envKey("openai_api_key")),
         anthropic_api_key: secretShape(stored.anthropic_api_key || "", envKey("anthropic_api_key")),
         gemini_api_key: secretShape(stored.gemini_api_key || "", envKey("gemini_api_key")),
         openai_base_url: stored.openai_base_url || process.env.OPENAI_BASE_URL || DEFAULT_OPENAI_BASE,
         anthropic_base_url: stored.anthropic_base_url || process.env.ANTHROPIC_BASE_URL || DEFAULT_ANTHROPIC_BASE,
         gemini_base_url: stored.gemini_base_url || process.env.GEMINI_BASE_URL || DEFAULT_GEMINI_BASE,
         llm_timeout_seconds: stored.llm_timeout_seconds || "",
         dedup_window_hours: await getDedupWindowHours(),
         agent_ingest_token: secretShape(stored.agent_ingest_token || "", envKey("agent_ingest_token")),
       },
     });
   } catch (e) {
     return NextResponse.json(
       { error: e instanceof Error ? e.message : "Failed to read LLM backend config" },
       { status: 500 }
     );
   }
 }
 export async function POST(req: NextRequest) {
   try {
     const gate = await apiGuard(req, { mutation: true });
     if (!gate.ok) return NextResponse.json({ error: gate.error }, { status: gate.status });
     // S1: keys and provider endpoints are owner-only once accounts exist.
     if (gate.user && gate.user.role !== "owner") {
       return NextResponse.json({ error: "Only the owner can change LLM backend settings" }, { status: 403 });
     }
     await ensureSeedDataOnce();
     const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
     // ---- validate ----
     const errors: string[] = [];
     const patch: Partial<Record<SettingKey, string>> = {};
     let generatedToken = "";
     if (body.provider !== undefined) {
       const p = String(body.provider);
       if (!PROVIDERS.includes(p as ProviderChoice)) errors.push(`provider must be one of: ${PROVIDERS.join(", ")}`);
       else patch.llm_provider = p;
     }
     if (body.dedup_window_hours !== undefined) {
       const n = Number(body.dedup_window_hours);
       if (!Number.isInteger(n) || n < 1 || n > 8760) errors.push("dedup_window_hours must be an integer between 1 and 8760");
       else patch.dedup_window_hours = String(n);
     }
     if (body.llm_timeout_seconds !== undefined) {
       const raw = String(body.llm_timeout_seconds).trim();
       if (raw === "") patch.llm_timeout_seconds = CLEAR_SENTINEL;
       else {
         const n = Number(raw);
         if (!Number.isInteger(n) || n < 3 || n > 120) errors.push("llm_timeout_seconds must be an integer between 3 and 120");
         else patch.llm_timeout_seconds = String(n);
       }
     }
     for (const key of URL_KEYS) {
       if (body[key] === undefined) continue;
       const v = String(body[key]).trim();
       if (v === "") continue; // leave unchanged
       if (v === CLEAR_SENTINEL) { patch[key] = CLEAR_SENTINEL; continue; }
       if (!/^https?:\/\//i.test(v)) errors.push(`${key} must start with http:// or https://`);
       else patch[key] = v;
     }
     for (const key of SECRET_KEYS) {
       if (body[key] === undefined) continue;
       const v = String(body[key]);
       if (v === "") continue; // leave-blank-to-keep
       if (v === CLEAR_SENTINEL) { patch[key] = CLEAR_SENTINEL; continue; }
       if (key === "agent_ingest_token" && v === "__generate__") {
         generatedToken = randomBytes(16).toString("hex");
         patch[key] = generatedToken;
         continue;
       }
       if (key !== "agent_ingest_token" && v.trim().length < 8) {
         errors.push(`${key} looks too short to be a valid key`);
         continue;
       }
       patch[key] = v.trim();
     }
     // ---- S1: a stored key may never follow a base-URL change silently ----
     const stored = await readSettings();
     for (const pair of KEYED_BASE_URLS) {
       const nextUrl = patch[pair.urlKey];
       if (nextUrl === undefined || nextUrl === CLEAR_SENTINEL) continue; // clearing reverts to the official default
       const currentUrl = normalizeBase(stored[pair.urlKey] || pair.envUrl() || pair.fallback);
       if (normalizeBase(nextUrl) === currentUrl) {
         delete patch[pair.urlKey]; // unchanged (e.g. Settings dialog re-sends current values)
         continue;
       }
       const existingKey = stored[pair.secretKey] || envKey(pair.secretKey);
       const keyInRequest = patch[pair.secretKey];
       const keyResupplied = keyInRequest !== undefined && keyInRequest !== CLEAR_SENTINEL;
       if (existingKey && !keyResupplied) {
         errors.push(
           `Changing ${pair.urlKey} requires re-entering ${pair.secretKey} in the same save, so the stored key is never sent to a new endpoint`
         );
       }
     }
     if (errors.length) {
       return NextResponse.json({ error: errors.join("; ") }, { status: 400 });
     }
     // ---- save + invalidate ----
     const savedKeys = await writeSettings(patch);
     llmBridge.invalidateRuntimeConfig();
     // ---- probe (unless explicitly disabled) ----
     let probe: Awaited<ReturnType<typeof llmBridge.probeBackend>> | null = null;
     if (body.probe === undefined || body.probe === true) {
       probe = await llmBridge.probeBackend();
     }
     const effective = await llmBridge.detectActiveBackend();
     return NextResponse.json({
       saved: savedKeys,
       probe,
       effective_backend: effective,
       generated_token: generatedToken, // shown once to the Settings dialog
       dedup_window_hours:
         patch.dedup_window_hours !== undefined ? Number(patch.dedup_window_hours) : await getDedupWindowHours(),
     });
   } catch (e) {
     return NextResponse.json(
       { error: e instanceof Error ? e.message : "Failed to save LLM backend config" },
       { status: 500 }
     );
   }
 }