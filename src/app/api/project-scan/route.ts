// POST /api/project-scan { projectId } — explicit import of a project's text/code files.
 //
 // S2: the project root must resolve (after symlinks/junctions) inside one of
 //     the directories listed in BRAIN_SCAN_ROOTS. Scanning is disabled when
 //     the variable is unset, so a stored rootPath like "C:/Users/<you>" can
 //     never be used to read arbitrary files off the machine.
 // S3: every file passes through the same Privacy Guard redaction as
 //     /api/capture before it reaches SQLite, the vault, or the vector index,
 //     and each scan writes an audit event.
 import { realpath } from "node:fs/promises";
 import { NextRequest, NextResponse } from "next/server";
 import { apiGuard } from "@/lib/auth";
 import { capture } from "@/lib/brain/pipeline";
 import { isSafeProjectPath, scanProjectFiles } from "@/lib/brain/project-scanner";
 import { sanitizeAndValidateCapture } from "@/lib/brain/privacy-redactor";
 import { recordAuditEvent } from "@/lib/brain/audit";
 import { getProjectById } from "@/lib/brain/store";
 import { db } from "@/lib/db";
 export const dynamic = "force-dynamic";
 /** Hard ceiling per request so one scan cannot monopolise the server. */
 const MAX_FILES_PER_SCAN = 2000;
 /** Mirrors the redactor's MAX_CONTENT_CHARS — longer files are stored truncated. */
 const MAX_CONTENT_CHARS = 150_000;
 function configuredScanRoots(): string[] {
   // Accept ";" or "," everywhere; also ":" on POSIX (Windows paths contain a drive colon).
   const separator = process.platform === "win32" ? /[;,]/ : /[;,:]/;
   return (process.env.BRAIN_SCAN_ROOTS ?? "")
     .split(separator)
     .map((p) => p.trim())
     .filter(Boolean);
 }
 type RootCheck = { ok: true; root: string } | { ok: false; status: 400 | 403; error: string };
 async function resolveAllowedRoot(rootPath: string): Promise<RootCheck> {
   const allowed = configuredScanRoots();
   if (allowed.length === 0) {
     return {
       ok: false,
       status: 403,
       error: "Project scanning is disabled. Set BRAIN_SCAN_ROOTS to the folder(s) that contain your projects (e.g. D:/Projects) and restart.",
     };
   }
   let realRoot: string;
   try {
     realRoot = await realpath(rootPath);
   } catch {
     return { ok: false, status: 400, error: "Project root path does not exist or is not readable" };
   }
   for (const candidate of allowed) {
     let realAllowed: string;
     try {
       realAllowed = await realpath(candidate);
     } catch {
       continue; // misconfigured entry — ignore rather than widen access
     }
     if (isSafeProjectPath(realAllowed, realRoot)) return { ok: true, root: realRoot };
   }
   return { ok: false, status: 403, error: "Project root is outside BRAIN_SCAN_ROOTS" };
 }
 export async function POST(req: NextRequest) {
   try {
     const gate = await apiGuard(req, { mutation: true });
     if (!gate.ok) return NextResponse.json({ error: gate.error }, { status: gate.status });
     const body = (await req.json().catch(() => ({}))) as Record<string, unknown>;
     const project = await getProjectById(String(body.projectId ?? ""));
     if (!project) return NextResponse.json({ error: "Project not found" }, { status: 404 });
     if (!project.rootPath) return NextResponse.json({ error: "Project has no root path" }, { status: 400 });
     const rootCheck = await resolveAllowedRoot(project.rootPath);
     if (!rootCheck.ok) {
       await recordAuditEvent({
         projectId: project.id,
         actorType: gate.user ? "user" : "system",
         actorId: gate.user?.id ?? null,
         eventType: "project.scan_rejected",
         entityType: "Project",
         entityId: project.id,
         details: { root_path: project.rootPath, reason: rootCheck.error },
       });
       return NextResponse.json({ error: rootCheck.error }, { status: rootCheck.status });
     }
     const scan = await scanProjectFiles(rootCheck.root);
     const files = scan.files.slice(0, MAX_FILES_PER_SCAN);
     const truncatedScan = scan.files.length > files.length;
     // Change detection: manifest (Setting row) + indexed metadata on existing items.
     const indexed = new Map<string, string>();
     const manifestKey = `project_scan:${project.id}`;
     const manifestRow = await db.setting.findUnique({ where: { key: manifestKey } });
     if (manifestRow) {
       try {
         for (const [relPath, hash] of Object.entries(JSON.parse(manifestRow.value) as Record<string, string>)) {
           indexed.set(relPath, hash);
         }
       } catch {
         // corrupt manifest — fall back to item metadata below
       }
     }
     const existing = await db.item.findMany({ where: { projectId: project.id }, select: { metadata: true } });
     for (const row of existing) {
       try {
         const m = JSON.parse(row.metadata) as { indexed_source_path?: string; indexed_content_hash?: string };
         if (m.indexed_source_path) indexed.set(m.indexed_source_path, m.indexed_content_hash ?? "");
       } catch {
         // ignore unparsable metadata
       }
     }
     let imported = 0;
     let unchanged = 0;
     let redactions = 0;
     let filesWithSecrets = 0;
     const skippedEmpty: string[] = [];
     for (const file of files) {
       if (indexed.get(file.relativePath) === file.hash) {
         unchanged++;
         continue;
       }
       // S3: same redaction as every other capture entrypoint.
       const privacy = sanitizeAndValidateCapture({
         rawContent: file.content,
         windowTitle: "",
         sourceApp: "Project File Scanner",
       });
       if (!privacy.sanitizedContent.trim()) {
         skippedEmpty.push(file.relativePath);
         continue;
       }
       redactions += privacy.redactionCount;
       if (privacy.redactionCount > 0) filesWithSecrets++;
       await capture({
         rawContent: privacy.sanitizedContent,
         itemType: "note",
         activeFilePath: file.absolutePath,
         sourceApp: "Project File Scanner",
         forcedProjectId: project.id,
         extraMetadata: {
           indexed_source_path: file.relativePath,
           indexed_content_hash: file.hash, // raw-file hash: change detection only
           indexed_at: new Date().toISOString(),
           provenance: "explicit-project-scan",
           content_hash: privacy.contentHash,
           privacy_redactions: privacy.redactionCount,
           ...(file.content.length > MAX_CONTENT_CHARS ? { content_truncated: true } : {}),
         },
       });
       imported++;
     }
     for (const file of files) indexed.set(file.relativePath, file.hash);
     const manifestValue = JSON.stringify(Object.fromEntries(indexed));
     await db.setting.upsert({
       where: { key: manifestKey },
       create: { key: manifestKey, value: manifestValue },
       update: { value: manifestValue },
     });
     const summary = {
       root: rootCheck.root,
       imported,
       unchanged,
       skipped: scan.skipped.length + skippedEmpty.length,
       errors: scan.errors.length,
       redactions,
       files_with_secrets: filesWithSecrets,
       truncated_scan: truncatedScan,
     };
     await recordAuditEvent({
       projectId: project.id,
       actorType: gate.user ? "user" : "system",
       actorId: gate.user?.id ?? null,
       eventType: "project.scanned",
       entityType: "Project",
       entityId: project.id,
       details: summary,
     });
     return NextResponse.json({
       projectId: project.id,
       rootPath: project.rootPath,
       ...summary,
       skippedFiles: [
         ...scan.skipped.slice(0, 100),
         ...skippedEmpty.slice(0, 20).map((p) => ({ path: p, reason: "empty after redaction" })),
       ],
       errorsDetail: scan.errors.slice(0, 100),
     });
   } catch (e) {
     return NextResponse.json(
       { error: e instanceof Error ? e.message : "Project scan failed" },
       { status: 500 }
     );
   }
 }