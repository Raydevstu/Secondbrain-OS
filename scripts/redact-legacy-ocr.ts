// scripts/redact-legacy-ocr.ts — A6: redact screenshot OCR text stored before S5.
//
//   bun scripts/redact-legacy-ocr.ts           dry run: reports affected rows only
//   bun scripts/redact-legacy-ocr.ts --apply   writes the redacted text
//
// Back up the database first. Uses DATABASE_URL (bun loads .env automatically).
// Never prints the secrets themselves.

import { PrismaClient } from "@prisma/client";
import { redactSecretsInText } from "../src/lib/brain/privacy-redactor";

const APPLY = process.argv.includes("--apply");
const BATCH = 200;
const db = new PrismaClient();

async function main() {
  console.log(`redact-legacy-ocr — ${APPLY ? "APPLY" : "dry run"} — DATABASE_URL=${process.env.DATABASE_URL ?? "(unset)"}`);
  let cursor: string | undefined;
  let scanned = 0;
  let affected = 0;
  let updated = 0;

  for (;;) {
    const rows = await db.brainAsset.findMany({
      select: { id: true, ocrText: true },
      orderBy: { id: "asc" },
      take: BATCH,
      ...(cursor ? { skip: 1, cursor: { id: cursor } } : {}),
    });
    if (rows.length === 0) break;

    for (const row of rows) {
      scanned++;
      const original = row.ocrText ?? "";
      if (!original) continue;
      const redacted = redactSecretsInText(original).text;
      if (redacted === original) continue;
      affected++;
      console.log(`  ${row.id}: ${original.length} → ${redacted.length} chars`);
      if (APPLY) {
        await db.brainAsset.update({ where: { id: row.id }, data: { ocrText: redacted } });
        updated++;
      }
    }
    cursor = rows[rows.length - 1].id;
  }

  console.log(`\nscanned ${scanned} asset(s); ${affected} contained secrets; ${APPLY ? `${updated} updated` : "run with --apply to fix"}`);
}

main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(() => db.$disconnect());