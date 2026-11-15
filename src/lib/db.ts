import { PrismaClient, type Prisma } from "@prisma/client";
 // S6: query logging wrote every captured note — including content later
 // redacted at the app layer — into stdout/dev.log/server.log, and grew
 // production logs without bound. Queries are now off by default; set
 // BRAIN_PRISMA_LOG_QUERIES=1 temporarily when debugging SQL.
 function prismaLogLevels(): Prisma.LogLevel[] {
   if (process.env.BRAIN_PRISMA_LOG_QUERIES === "1") return ["query", "warn", "error"];
   return process.env.NODE_ENV === "production" ? ["error"] : ["warn", "error"];
 }
 const globalForPrisma = globalThis as unknown as {
   prisma: PrismaClient | undefined;
 };
 export const db =
   globalForPrisma.prisma ??
   new PrismaClient({
     log: prismaLogLevels(),
   });
 if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = db;