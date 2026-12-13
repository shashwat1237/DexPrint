import { Pool, QueryResult, QueryResultRow } from "pg";

declare global {
  // eslint-disable-next-line no-var
  var __dexprintPgPool: Pool | undefined;
}

export function isDatabaseConfigured(): boolean {
  return Boolean(process.env.DATABASE_URL && process.env.DATABASE_URL.trim().length > 0);
}

function createPool(): Pool {
  const rawUrl = process.env.DATABASE_URL?.trim();
  if (!rawUrl) {
    throw new Error("DATABASE_URL environment variable is not configured.");
  }

  const parsed = new URL(rawUrl);
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "::1";
  const sslMode = parsed.searchParams.get("sslmode")?.toLowerCase();
  const needsSsl = !isLocal && sslMode !== "disable";

  // Strip libpq sslmode/uselibpqcompat so pg-connection-string does not override rejectUnauthorized: false
  parsed.searchParams.delete("sslmode");
  parsed.searchParams.delete("uselibpqcompat");

  return new Pool({
    connectionString: parsed.toString(),
    max: 3,
    idleTimeoutMillis: 10_000,
    connectionTimeoutMillis: 10_000,
    ssl: needsSsl ? { rejectUnauthorized: false } : undefined,
  });
}

export function getPool(): Pool {
  const g = globalThis as typeof globalThis & { __dexprintPgPool?: Pool };
  if (!g.__dexprintPgPool) {
    g.__dexprintPgPool = createPool();
  }
  return g.__dexprintPgPool;
}

/**
 * Execute an unnamed parameterized SQL query (PgBouncer / Transaction Pooler safe).
 */
export async function query<T extends QueryResultRow = QueryResultRow>(
  text: string,
  params: unknown[] = []
): Promise<QueryResult<T>> {
  const pool = getPool();
  return pool.query<T>(text, params);
}
