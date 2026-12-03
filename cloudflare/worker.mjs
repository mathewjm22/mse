import { DurableObject } from "cloudflare:workers";

/**
 * IM Preceptor Dashboard - Authenticated Cloudflare Worker API
 *
 * Storage: SQLite-backed Durable Object (CLINIC_LOG / ClinicLog)
 * Auth: Bearer token checked against Worker secret PRECEPTOR_TOKEN
 * Endpoints:
 *   GET  /api/entries?limit=500&offset=0
 *   POST /api/entries
 */

const MAX_BODY_BYTES = 64 * 1024; // 64 KB payload limit
const DEFAULT_LIMIT = 500;
const MAX_LIMIT = 1000;
const STABLE_DO_NAME = "preceptor-log-v1";

const ALLOWED_ENTRY_TYPES = new Set([
  "observation",
  "other_domain",
  "award",
  "cohort",
  "exposure",
  "teaching_case_assigned"
]);

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

// ============================================================================
// Durable Object: SQLite-backed ClinicLog
// ============================================================================
export class ClinicLog extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);

    // Initialize the SQLite schema inside the Durable Object on startup.
    // No D1 database or external SQL import is required.
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS entries (
        id TEXT PRIMARY KEY,
        student_id TEXT NOT NULL,
        entry_type TEXT NOT NULL,
        clinic_date TEXT NOT NULL,
        created_at TEXT NOT NULL,
        payload TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_entries_date
        ON entries (clinic_date DESC, created_at DESC);
    `);
  }

  /**
   * Fetch paginated entries ordered newest-first.
   */
  async listEntries(limit = DEFAULT_LIMIT, offset = 0) {
    const safeLimit = Math.max(1, Math.min(MAX_LIMIT, Number(limit) || DEFAULT_LIMIT));
    const safeOffset = Math.max(0, Number(offset) || 0);

    const rows = this.ctx.storage.sql
      .exec(
        `SELECT payload FROM entries
         ORDER BY clinic_date DESC, created_at DESC
         LIMIT ? OFFSET ?`,
        safeLimit,
        safeOffset
      )
      .toArray();

    const totalRow = this.ctx.storage.sql
      .exec(`SELECT COUNT(*) AS count FROM entries`)
      .one();

    const entries = rows.map((row) => JSON.parse(row.payload));
    return {
      entries,
      pagination: {
        limit: safeLimit,
        offset: safeOffset,
        total: Number(totalRow?.count ?? entries.length)
      }
    };
  }

  /**
   * Idempotently store a single entry using bound SQL parameters.
   * If an identical id/idempotencyKey already exists, it is not duplicated.
   */
  async saveEntry(entry) {
    const id = String(entry.idempotencyKey || entry.id);
    const studentId = String(entry.studentId || "LIC-DEFAULT").slice(0, 64);
    const entryType = String(entry.type);
    const clinicDate = String(entry.date);
    const createdAt = String(entry.createdAt || new Date().toISOString());

    // Normalize id on the stored JSON payload
    const normalized = { ...entry, id, idempotencyKey: id, studentId, createdAt };
    const payload = JSON.stringify(normalized);

    const cursor = this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO entries
        (id, student_id, entry_type, clinic_date, created_at, payload)
       VALUES (?, ?, ?, ?, ?, ?)`,
      id,
      studentId,
      entryType,
      clinicDate,
      createdAt,
      payload
    );

    return {
      ok: true,
      id,
      deduplicated: cursor.rowsWritten === 0
    };
  }
}

// ============================================================================
// Worker Helpers: CORS, Timing-Safe Auth, Validation, Responses
// ============================================================================

/**
 * Build CORS headers strictly matching env.APP_ORIGIN (origin only, no path).
 * Remember: CORS restricts browser origins; it is NOT authentication.
 */
function buildCorsHeaders(request, env) {
  const headers = new Headers();
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Vary", "Origin");

  const requestOrigin = request.headers.get("Origin");
  const allowedOrigin = (env.APP_ORIGIN || "").trim().replace(/\/+$/, "");

  if (requestOrigin && allowedOrigin && requestOrigin === allowedOrigin) {
    headers.set("Access-Control-Allow-Origin", allowedOrigin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
    headers.set("Access-Control-Max-Age", "86400");
  }

  return headers;
}

function jsonResponse(data, status, corsHeaders) {
  const headers = new Headers(corsHeaders);
  headers.set("Content-Type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(data), { status, headers });
}

/**
 * Constant-time string comparison to prevent timing leaks on PRECEPTOR_TOKEN.
 */
function timingSafeMatch(provided, expected) {
  if (!provided || !expected) return false;
  const encoder = new TextEncoder();
  const a = encoder.encode(provided);
  const b = encoder.encode(expected);
  if (a.byteLength !== b.byteLength) return false;
  return crypto.subtle.timingSafeEqual(a, b);
}

/**
 * Verify Authorization: Bearer <PRECEPTOR_TOKEN>
 */
function isAuthenticated(request, env) {
  const expectedToken = env.PRECEPTOR_TOKEN;
  if (!expectedToken || typeof expectedToken !== "string") {
    return false;
  }
  const authHeader = request.headers.get("Authorization") || "";
  if (!authHeader.startsWith("Bearer ")) {
    return false;
  }
  const providedToken = authHeader.slice("Bearer ".length).trim();
  return timingSafeMatch(providedToken, expectedToken);
}

/**
 * Validate incoming POST /api/entries payload before writing to SQLite.
 */
function validateEntry(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return "Payload must be a JSON object.";
  }

  const id = body.idempotencyKey || body.id;
  if (typeof id !== "string" || id.trim().length === 0 || id.length > 128) {
    return "Entry requires a valid string 'id' or 'idempotencyKey' (1-128 chars).";
  }

  if (!ALLOWED_ENTRY_TYPES.has(body.type)) {
    return `Unsupported entry type. Allowed: ${Array.from(ALLOWED_ENTRY_TYPES).join(", ")}.`;
  }

  if (typeof body.date !== "string" || !ISO_DATE_RE.test(body.date)) {
    return "Entry requires a valid 'date' in YYYY-MM-DD format.";
  }

  if (body.type === "exposure") {
    if (!Array.isArray(body.tags) || body.tags.length === 0 || body.tags.length > 30) {
      return "Exposure entries must include a non-empty 'tags' array (max 30 tags).";
    }
  }

  return null;
}

// ============================================================================
// Worker Fetch Entrypoint
// ============================================================================
export default {
  async fetch(request, env) {
    const corsHeaders = buildCorsHeaders(request, env);
    const url = new URL(request.url);

    // 1. Handle CORS Preflight
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    // 2. Route Check (only /api/entries is served)
    if (url.pathname !== "/api/entries") {
      return jsonResponse({ error: "Not found" }, 404, corsHeaders);
    }

    // 3. Authenticate EVERY GET and POST request
    if (!isAuthenticated(request, env)) {
      const unauthHeaders = new Headers(corsHeaders);
      unauthHeaders.set("WWW-Authenticate", 'Bearer realm="im-preceptor-api"');
      return jsonResponse({ error: "Unauthorized" }, 401, unauthHeaders);
    }

    // 4. Get the single-preceptor Durable Object instance
    const stub = env.CLINIC_LOG.get(env.CLINIC_LOG.idFromName(STABLE_DO_NAME));

    try {
      // GET /api/entries
      if (request.method === "GET") {
        const limitParam = url.searchParams.get("limit");
        const offsetParam = url.searchParams.get("offset");
        const result = await stub.listEntries(limitParam, offsetParam);
        return jsonResponse(result, 200, corsHeaders);
      }

      // POST /api/entries
      if (request.method === "POST") {
        const contentLength = Number(request.headers.get("Content-Length") || 0);
        if (contentLength > MAX_BODY_BYTES) {
          return jsonResponse({ error: "Payload too large (max 64 KB)." }, 413, corsHeaders);
        }

        const rawText = await request.text();
        if (new TextEncoder().encode(rawText).byteLength > MAX_BODY_BYTES) {
          return jsonResponse({ error: "Payload too large (max 64 KB)." }, 413, corsHeaders);
        }

        let parsed;
        try {
          parsed = JSON.parse(rawText);
        } catch {
          return jsonResponse({ error: "Invalid JSON body." }, 400, corsHeaders);
        }

        const validationError = validateEntry(parsed);
        if (validationError) {
          return jsonResponse({ error: validationError }, 400, corsHeaders);
        }

        const saved = await stub.saveEntry(parsed);
        return jsonResponse(saved, saved.deduplicated ? 200 : 201, corsHeaders);
      }

      return jsonResponse({ error: "Method not allowed" }, 405, corsHeaders);
    } catch (err) {
      return jsonResponse(
        { error: "Internal server error", detail: err?.message || "Unexpected failure" },
        500,
        corsHeaders
      );
    }
  }
};
