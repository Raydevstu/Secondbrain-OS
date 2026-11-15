// POST /api/auth/pin — opt-in local quick unlocking (lower assurance than a passkey).
 //
 // S4: the previous limiter was keyed on X-Forwarded-For, which any client can
 // rotate per attempt. Brain OS is a single-owner appliance, so the limiter is
 // now GLOBAL: 5 failures within 15 minutes lock PIN login for 15 minutes for
 // everyone. Password login is unaffected, so a lockout is never a full denial.
 // Failures are also delayed, the PIN must be at least 6 characters, and
 // cross-site posts are rejected.
 import { timingSafeEqual } from "node:crypto";
 import { NextRequest, NextResponse } from "next/server";
 import { db } from "@/lib/db";
 import { checkTrustedRequest, issueSessionToken, SESSION_TTL_SECONDS, type Role } from "@/lib/auth";
 export const dynamic = "force-dynamic";
 const WINDOW_MS = 15 * 60 * 1000;
 const MAX_FAILURES = 5;
 const LOCKOUT_MS = 15 * 60 * 1000;
 const MIN_PIN_LENGTH = 6;
 const FAILURE_DELAY_MS = 400;
 interface PinLimiter {
   failures: number[]; // timestamps inside the rolling window
   lockedUntil: number;
 }
 const limiter: PinLimiter = { failures: [], lockedUntil: 0 };
 function isLocked(now: number): boolean {
   return now < limiter.lockedUntil;
 }
 function recordFailure(now: number): void {
   limiter.failures = limiter.failures.filter((t) => now - t < WINDOW_MS);
   limiter.failures.push(now);
   if (limiter.failures.length >= MAX_FAILURES) {
     limiter.lockedUntil = now + LOCKOUT_MS;
     limiter.failures = [];
   }
 }
 function resetLimiter(): void {
   limiter.failures = [];
   limiter.lockedUntil = 0;
 }
 const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
 function isBrowserForm(req: NextRequest): boolean {
   return req.headers.get("content-type")?.includes("application/x-www-form-urlencoded") ?? false;
 }
 function formRedirect(result: "invalid" | "disabled" | "limited") {
   return new NextResponse(null, { status: 303, headers: { Location: `/local-pin?${result}=1` } });
 }
 function sameSecret(value: string, configured: string): boolean {
   const a = Buffer.from(value);
   const b = Buffer.from(configured);
   return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
 }
 export async function POST(req: NextRequest) {
   const form = isBrowserForm(req);
   const trust = checkTrustedRequest(req);
   if (!trust.ok) return NextResponse.json({ error: trust.error }, { status: trust.status });
   const configuredPin = process.env.AUTH_LOCAL_PIN?.trim() ?? "";
   if (!configuredPin || configuredPin.length < MIN_PIN_LENGTH) {
     if (configuredPin) {
       console.warn(`[auth/pin] AUTH_LOCAL_PIN is shorter than ${MIN_PIN_LENGTH} characters — PIN login disabled`);
     }
     return form
       ? formRedirect("disabled")
       : NextResponse.json({ error: "Local PIN login is not enabled" }, { status: 404 });
   }
   if (isLocked(Date.now())) {
     return form
       ? formRedirect("limited")
       : NextResponse.json({ error: "Too many attempts. Try again later." }, { status: 429 });
   }
   try {
     const body = form ? Object.fromEntries(await req.formData()) : await req.json().catch(() => ({}));
     const pin = String(body.pin ?? "");
     if (!sameSecret(pin, configuredPin)) {
       recordFailure(Date.now());
       await sleep(FAILURE_DELAY_MS);
       return form
         ? formRedirect("invalid")
         : NextResponse.json({ error: "Invalid local PIN" }, { status: 401 });
     }
     const owner = await db.userAccount.findFirst({ where: { role: "owner" }, orderBy: { createdAt: "asc" } });
     if (!owner) {
       return form
         ? formRedirect("disabled")
         : NextResponse.json({ error: "No owner account is configured" }, { status: 404 });
     }
     resetLimiter();
     const { token, exp } = await issueSessionToken({
       id: owner.id,
       email: owner.email,
       name: owner.name,
       role: owner.role as Role,
     });
     const res = form
       ? new NextResponse(null, { status: 303, headers: { Location: "/?pin-login=1" } })
       : NextResponse.json({ ok: true, expires_at: exp });
     res.cookies.set("brain_session", token, {
       httpOnly: true,
       sameSite: "lax",
       path: "/",
       maxAge: SESSION_TTL_SECONDS,
     });
     return res;
   } catch (error) {
     console.error("Local PIN login failed", error instanceof Error ? error.message : "unknown error");
     return form
       ? formRedirect("invalid")
       : NextResponse.json({ error: "Local PIN login failed" }, { status: 500 });
   }
 }