// Project Brain OS — Auth Core (credential accounts, HS256 JWT httpOnly sessions,
 // RBAC) + S1 network trust boundary.
 //
 // S1: every guarded request first passes checkTrustedRequest():
 //   - Host must be loopback (localhost / 127.0.0.1 / ::1) or listed in
 //     BRAIN_ALLOWED_HOSTS → blocks DNS-rebinding attacks.
 //   - Browser requests from other sites (Sec-Fetch-Site: cross-site, or an
 //     Origin whose hostname differs from Host) are rejected → blocks CSRF
 //     against open mode, where no cookie is needed.
 //   - Open (bootstrap) mode is served to loopback hosts only.
 // Binding the server to 127.0.0.1 is still the primary control: a LAN client
 // can forge the Host header, so these checks are defence in depth.
 import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
 import { db } from "@/lib/db";
 export const SESSION_COOKIE = "brain_session";
 export const SESSION_TTL_SECONDS = 7 * 24 * 3600; // 7 days, sliding via /api/auth/refresh
 const SCRYPT_KEYLEN = 64;
 const JWT_SECRET_KEY = "auth_jwt_secret"; // Setting-table row; deliberately NOT in SETTING_KEYS
 export type Role = "owner" | "editor" | "viewer";
 export interface SessionUser {
   id: string;
   email: string;
   name: string;
   role: Role;
 }
 // ---------- passwords ----------
 export function hashPassword(password: string): string {
   const salt = randomBytes(16).toString("hex");
   const hash = scryptSync(password, salt, SCRYPT_KEYLEN).toString("hex");
   return `${salt}:${hash}`;
 }
 export function verifyPassword(password: string, stored: string): boolean {
   const [salt, hash] = stored.split(":");
   if (!salt || !hash) return false;
   const candidate = scryptSync(password, salt, SCRYPT_KEYLEN);
   const expected = Buffer.from(hash, "hex");
   return candidate.length === expected.length && timingSafeEqual(candidate, expected);
 }
 // ---------- JWT (HS256, node:crypto) ----------
 const b64url = (buf: Buffer | string) =>
   Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
 const fromB64url = (s: string) => Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64");
 interface JwtPayload extends SessionUser {
   iat: number;
   exp: number;
 }
 async function jwtSecret(): Promise<Buffer> {
   const row = await db.setting.findUnique({ where: { key: JWT_SECRET_KEY } }).catch(() => null);
   if (row?.value) return Buffer.from(row.value, "hex");
   // Pre-bootstrap fallback: only verifies tokens nobody has been issued.
   return createHmac("sha256", "brain-os-dev-secret").update("jwt").digest();
 }
 export async function issueSessionToken(user: SessionUser): Promise<{ token: string; exp: number }> {
   const issuedAt = Math.floor(Date.now() / 1000);
   const exp = issuedAt + SESSION_TTL_SECONDS;
   const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
   const payload: JwtPayload = { ...user, iat: issuedAt, exp };
   const body = b64url(JSON.stringify(payload));
   const secret = await jwtSecret();
   const sig = b64url(createHmac("sha256", secret).update(`${header}.${body}`).digest());
   return { token: `${header}.${body}.${sig}`, exp };
 }
 export async function verifySessionToken(token: string | null | undefined): Promise<SessionUser | null> {
   if (!token) return null;
   const parts = token.split(".");
   if (parts.length !== 3) return null;
   const [header, body, sig] = parts;
   const secret = await jwtSecret();
   const expected = createHmac("sha256", secret).update(`${header}.${body}`).digest();
   const provided = fromB64url(sig);
   if (provided.length !== expected.length || !timingSafeEqual(provided, expected)) return null;
   let payload: JwtPayload;
   try {
     payload = JSON.parse(fromB64url(body).toString("utf8")) as JwtPayload;
   } catch {
     return null;
   }
   if (typeof payload.exp !== "number" || payload.exp < Math.floor(Date.now() / 1000)) return null;
   if (!payload.id || !payload.email || !payload.role) return null;
   return { id: payload.id, email: payload.email, name: payload.name, role: payload.role };
 }
 // ---------- auth state / bootstrap semantics ----------
 export type AuthMode = "open" | "enforced";
 export interface AuthState {
   mode: AuthMode;
   accountCount: number;
 }
 /** Enforced once an account exists, unless auth_mode is explicitly "open". */
 export async function getAuthState(): Promise<AuthState> {
   const [accountCount, modeRow] = await Promise.all([
     db.userAccount.count().catch(() => 0),
     db.setting.findUnique({ where: { key: "auth_mode" } }).catch(() => null),
   ]);
   if (accountCount === 0) return { mode: "open", accountCount };
   const override = (modeRow?.value ?? "").trim();
   return { mode: override === "open" ? "open" : "enforced", accountCount };
 }
 export async function getJwtSecretForSetup(): Promise<string> {
   const row = await db.setting.findUnique({ where: { key: JWT_SECRET_KEY } }).catch(() => null);
   if (row?.value) return row.value;
   const secret = randomBytes(32).toString("hex");
   await db.setting.upsert({
     where: { key: JWT_SECRET_KEY },
     create: { key: JWT_SECRET_KEY, value: secret },
     update: { value: secret },
   });
   return secret;
 }
 // ---------- cookie helpers ----------
 export function sessionCookieOptions(maxAgeSeconds: number) {
   return {
     httpOnly: true,
     sameSite: "lax" as const,
     path: "/",
     maxAge: maxAgeSeconds,
     secure: false, // plain-HTTP localhost; httpOnly + SameSite=Lax still apply
   };
 }
 export function readSessionCookie(req: Request): string | null {
   const header = req.headers.get("cookie");
   if (!header) return null;
   for (const part of header.split(";")) {
     const [k, ...rest] = part.trim().split("=");
     if (k === SESSION_COOKIE) return rest.join("=");
   }
   return null;
 }
 /** Extracts an agent ingest token from Authorization: Bearer *** X-Brain-Token. */
 export function readAgentToken(req: Request): string | null {
   const auth = req.headers.get("authorization");
   if (auth?.toLowerCase().startsWith("bearer ")) return auth.slice(7).trim();
   return req.headers.get("x-brain-token");
 }
 // ---------- S1: network trust boundary ----------
 const LOOPBACK_HOSTNAMES = new Set(["localhost", "127.0.0.1", "::1"]);
 /** "127.0.0.1:3000" -> "127.0.0.1", "[::1]:3000" -> "::1", "Localhost" -> "localhost". */
 function hostnameOf(rawHost: string): string {
   const value = rawHost.trim().toLowerCase();
   if (!value) return "";
   if (value.startsWith("[")) {
     const end = value.indexOf("]");
     return end > 0 ? value.slice(1, end) : value;
   }
   const firstColon = value.indexOf(":");
   // Exactly one colon = host:port. More than one = bare IPv6 without port.
   if (firstColon > -1 && firstColon === value.lastIndexOf(":")) return value.slice(0, firstColon);
   return value;
 }
 function extraAllowedHostnames(): Set<string> {
   return new Set(
     (process.env.BRAIN_ALLOWED_HOSTS ?? "")
       .split(",")
       .map((h) => hostnameOf(h))
       .filter(Boolean),
   );
 }
 export type TrustCheckResult =
   | { ok: true; loopback: boolean }
   | { ok: false; status: 403; error: string };
 /**
  * Rejects requests addressed to an unexpected Host (DNS rebinding) and
  * browser requests initiated by another site (CSRF). Requests without an
  * Origin header (curl, desktop agent, MCP server, test suites) pass.
  */
 export function checkTrustedRequest(req: Request): TrustCheckResult {
   const hostname = hostnameOf(req.headers.get("host") ?? "");
   const loopback = LOOPBACK_HOSTNAMES.has(hostname);
   if (!loopback && !extraAllowedHostnames().has(hostname)) {
     return {
       ok: false,
       status: 403,
       error: `Host '${hostname || "(none)"}' is not allowed. Add it to BRAIN_ALLOWED_HOSTS to serve Brain OS on that address.`,
     };
   }
   if (req.headers.get("sec-fetch-site") === "cross-site") {
     return { ok: false, status: 403, error: "Cross-site requests are not allowed" };
   }
   const origin = req.headers.get("origin");
   if (origin !== null) {
     let originHostname = "";
     try {
       originHostname = origin === "null" ? "" : new URL(origin).hostname.toLowerCase().replace(/^\[|\]$/g, "");
     } catch {
       originHostname = "";
     }
     if (!originHostname || originHostname !== hostname) {
       return { ok: false, status: 403, error: "Request origin does not match this Brain OS host" };
     }
   }
   return { ok: true, loopback };
 }
 // ---------- API guard ----------
 export interface ApiGuardOptions {
   /** true => require role owner|editor (viewer gets 403). */
   mutation?: boolean;
   /** true => the desktop-agent ingest token is also accepted (capture pipeline). */
   allowAgentToken?: boolean;
 }
 export type ApiGuardResult =
   | { ok: true; user: SessionUser | null; mode: AuthMode; viaAgent: boolean }
   | { ok: false; status: 401 | 403; error: string };
 /** Single enforcement point used by every protected route. */
 export async function apiGuard(req: Request, opts: ApiGuardOptions = {}): Promise<ApiGuardResult> {
   const trust = checkTrustedRequest(req);
   if (!trust.ok) return trust;
   const state = await getAuthState();
   if (state.mode === "open") {
     // S1: credential-free mode is a localhost-only convenience.
     if (!trust.loopback) {
       return {
         ok: false,
         status: 403,
         error: "Open mode only serves localhost. Create an owner account before exposing Brain OS on another address.",
       };
     }
     return { ok: true, user: null, mode: state.mode, viaAgent: false };
   }
   const user = await verifySessionToken(readSessionCookie(req));
   if (user) {
     if (opts.mutation && user.role === "viewer") {
       return { ok: false, status: 403, error: "Your role (viewer) is read-only for this action" };
     }
     return { ok: true, user, mode: state.mode, viaAgent: false };
   }
   if (opts.allowAgentToken) {
     const { checkAgentToken } = await import("@/lib/brain/settings");
     const agent = await checkAgentToken(readAgentToken(req));
     // Only a configured AND matching token counts — trusted mode must never
     // bypass session enforcement.
     if (agent.required && agent.ok) return { ok: true, user: null, mode: state.mode, viaAgent: true };
   }
   return { ok: false, status: 401, error: "Authentication required — sign in to Project Brain OS" };
 }