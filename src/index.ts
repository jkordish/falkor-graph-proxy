import cors from "@fastify/cors";
import dotenv from "dotenv";
import Fastify from "fastify";
import type { FastifyReply, FastifyRequest } from "fastify";
import { makeAuthPreHandler } from "./auth.js";
import { registerEnhancementRoutes } from "./enhancementRoutes.js";
import { FalkorService, sanitizeError } from "./falkorClient.js";
import { extractGraphFacts } from "./graphFacts.js";
import type { AppConfig, CypherRequestBody, JsonObject, NormalizedSignalV1, SyncResponse } from "./types.js";

dotenv.config({ path: process.env.ENV_FILE || ".env", quiet: true });

const writeCommandRegex = /\b(?:CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP)\b/i;
const writeProcedureRegex = /\b(?:db\.idx\.fulltext\.createNodeIndex)\b/i;
const bodyLimitBytes = 2 * 1024 * 1024;

function envString(name: string, fallback = ""): string {
  return process.env[name]?.trim() ?? fallback;
}

function envNumber(name: string, fallback: number): number {
  const raw = envString(name);
  if (!raw) {
    return fallback;
  }

  const value = Number(raw);
  return Number.isFinite(value) ? value : fallback;
}

function envBoolean(name: string, fallback: boolean): boolean {
  const raw = envString(name);
  if (!raw) {
    return fallback;
  }

  return ["1", "true", "yes", "on"].includes(raw.toLowerCase());
}

function envStringList(name: string, fallback: string[] = []): string[] {
  const raw = envString(name);
  if (!raw) {
    return fallback;
  }

  return raw
    .split(",")
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
}

function envIntegerInRange(name: string, fallback: number, min: number, max: number): number {
  const value = Math.floor(envNumber(name, fallback));
  if (!Number.isFinite(value)) {
    return fallback;
  }

  return Math.max(min, Math.min(max, value));
}

function envVectorSimilarity(): AppConfig["vectorSimilarity"] {
  const raw = envString("VECTOR_SIMILARITY", "cosine").toLowerCase();
  return raw === "euclidean" ? "euclidean" : "cosine";
}

function loadConfig(): AppConfig {
  const proxyAuthToken = envString("PROXY_AUTH_TOKEN");
  if (!proxyAuthToken || proxyAuthToken === "change-me-long-random-token") {
    throw new Error("PROXY_AUTH_TOKEN must be configured");
  }

  const host = envString("HOST", "127.0.0.1");
  if (!["127.0.0.1", "localhost", "::1"].includes(host)) {
    throw new Error("HOST must be a loopback address");
  }

  return {
    port: envIntegerInRange("PORT", 8787, 1, 65535),
    host,
    corsOrigins: envStringList("CORS_ORIGINS", ["http://localhost:5173", "http://localhost:3000"]),
    proxyAuthToken,
    falkorHost: envString("FALKORDB_HOST"),
    falkorPort: envIntegerInRange("FALKORDB_PORT", 6379, 1, 65535),
    falkorUsername: envString("FALKORDB_USERNAME"),
    falkorPassword: envString("FALKORDB_PASSWORD"),
    falkorGraphName: envString("FALKORDB_GRAPH_NAME", "osint_graph"),
    falkorTls: envBoolean("FALKORDB_TLS", false),
    maxQueryTimeoutMs: envIntegerInRange("MAX_QUERY_TIMEOUT_MS", 30000, 1000, 120000),
    maxResultRows: envIntegerInRange("MAX_RESULT_ROWS", 500, 1, 5000),
    maxSyncSignals: envIntegerInRange("MAX_SYNC_SIGNALS", 1000, 1, 10000),
    vectorEnabled: envBoolean("VECTOR_ENABLED", true),
    vectorDimension: envIntegerInRange("VECTOR_DIMENSION", 1536, 1, 4096),
    vectorSimilarity: envVectorSimilarity(),
    vectorHnswM: envIntegerInRange("VECTOR_HNSW_M", 16, 1, 128),
    vectorHnswEfConstruction: envIntegerInRange("VECTOR_HNSW_EF_CONSTRUCTION", 200, 1, 1000),
    vectorHnswEfRuntime: envIntegerInRange("VECTOR_HNSW_EF_RUNTIME", 10, 1, 1000),
    maxVectorUpsert: envIntegerInRange("MAX_VECTOR_UPSERT", 50, 1, 500),
    maxVectorSearchK: envIntegerInRange("MAX_VECTOR_SEARCH_K", 25, 1, 100),
    maxAlgorithmRows: envIntegerInRange("MAX_ALGORITHM_ROWS", 1000, 1, 10000),
    maxBfsDepth: envIntegerInRange("MAX_BFS_DEPTH", 3, 1, 3),
    maxBfsNodes: envIntegerInRange("MAX_BFS_NODES", 200, 1, 1000),
    maxBfsEdges: envIntegerInRange("MAX_BFS_EDGES", 400, 1, 2000),
    nodeEnv: envString("NODE_ENV", "production")
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parsePositiveInteger(value: unknown, fallback: number, max: number): number {
  const numeric = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(numeric) || numeric <= 0) {
    return fallback;
  }

  return Math.min(Math.floor(numeric), max);
}

function sanitizeCypherForReadOnlyCheck(query: string): string {
  return query
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/.*$/gm, " ")
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/"(?:\\.|[^"\\])*"/g, "\"\"")
    .replace(/`(?:\\.|[^`\\])*`/g, "``");
}

function validateCypherBody(body: unknown): CypherRequestBody {
  if (!isRecord(body)) {
    throw new Error("request body must be an object");
  }

  if (typeof body.query !== "string" || body.query.trim().length === 0) {
    throw new Error("query must be a non-empty string");
  }

  if (body.params !== undefined && !isRecord(body.params)) {
    throw new Error("params must be an object when provided");
  }

  if (body.readOnly !== undefined && typeof body.readOnly !== "boolean") {
    throw new Error("readOnly must be a boolean when provided");
  }

  return {
    query: body.query,
    params: body.params as JsonObject | undefined,
    readOnly: body.readOnly,
    timeoutMs: typeof body.timeoutMs === "number" ? body.timeoutMs : undefined,
    maxRows: typeof body.maxRows === "number" ? body.maxRows : undefined
  };
}

function validateSignalsBody(body: unknown, maxSyncSignals: number): NormalizedSignalV1[] {
  if (!isRecord(body) || !Array.isArray(body.signals)) {
    throw new Error("signals must be an array");
  }

  if (body.signals.length > maxSyncSignals) {
    throw new Error(`signals exceeds max of ${maxSyncSignals}`);
  }

  if (!body.signals.every(isRecord)) {
    throw new Error("every signal must be an object");
  }

  for (const signal of body.signals) {
    const id = typeof signal.id === "string" ? signal.id.trim() : "";
    const signalId = typeof signal.signal_id === "string" ? signal.signal_id.trim() : "";
    if (!id && !signalId) {
      throw new Error("every signal must include id or signal_id");
    }
  }

  return body.signals as NormalizedSignalV1[];
}

function validateSignalIdsBody(body: unknown, maxRows: number): string[] {
  if (!isRecord(body) || !Array.isArray(body.signalIds)) {
    throw new Error("signalIds must be an array");
  }

  const ids = body.signalIds.filter((value): value is string => typeof value === "string" && value.trim().length > 0);
  return [...new Set(ids.map((id) => id.trim()))].slice(0, maxRows);
}

function relationCount(facts: ReturnType<typeof extractGraphFacts>): number {
  return (
    facts.signalSources.length +
    facts.signalEntities.length +
    facts.signalRegions.length +
    facts.signalCategories.length +
    facts.signalWatchlists.length
  );
}

async function main() {
  const config = loadConfig();
  const falkor = new FalkorService(config);
  const requireAuth = makeAuthPreHandler(config.proxyAuthToken);
  const app = Fastify({
    bodyLimit: bodyLimitBytes,
    logger: {
      level: envString("LOG_LEVEL", "info"),
      redact: ["req.headers.authorization", "headers.authorization"]
    }
  });

  await app.register(cors, {
    origin(origin, callback) {
      const allowedOrigins = new Set(config.corsOrigins);
      if (!origin || allowedOrigins.has(origin)) {
        callback(null, true);
        return;
      }

      callback(null, false);
    },
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["authorization", "content-type"]
  });

  app.get("/healthz", async () => ({
    ok: true,
    status: "ok",
    mode: "node-proxy"
  }));

  app.get("/health", { preHandler: requireAuth }, async () => {
    const health = await falkor.healthCheck();
    return {
      ok: health.connected,
      connected: health.connected,
      graphName: config.falkorGraphName,
      mode: "node-proxy",
      ...(health.error ? { error: health.error } : {})
    };
  });

  async function cypherHandler(request: FastifyRequest, reply: FastifyReply) {
    let body: CypherRequestBody;
    try {
      body = validateCypherBody(request.body);
    } catch (error) {
      return reply.code(400).send({ ok: false, error: error instanceof Error ? error.message : "invalid request" });
    }

    const readOnly = body.readOnly ?? true;
    const sanitizedQuery = sanitizeCypherForReadOnlyCheck(body.query);
    if (readOnly && (writeCommandRegex.test(sanitizedQuery) || writeProcedureRegex.test(sanitizedQuery))) {
      return reply.code(400).send({ ok: false, error: "readOnly query rejected write/destructive command" });
    }

    const timeoutMs = parsePositiveInteger(body.timeoutMs, config.maxQueryTimeoutMs, config.maxQueryTimeoutMs);
    const maxRows = parsePositiveInteger(body.maxRows, config.maxResultRows, config.maxResultRows);
    const started = Date.now();
    try {
      const result = await falkor.query(body.query, body.params, timeoutMs);
      return {
        ok: true,
        rows: result.rows.slice(0, maxRows),
        stats: result.stats,
        durationMs: Date.now() - started
      };
    } catch (error) {
      return reply.code(503).send({ ok: false, error: sanitizeError(error, config), durationMs: Date.now() - started });
    }
  }

  app.post("/cypher", { preHandler: requireAuth }, cypherHandler);
  app.post("/query", { preHandler: requireAuth }, cypherHandler);

  registerEnhancementRoutes(app, falkor, config, requireAuth);

  app.post("/sync", { preHandler: requireAuth }, async (request, reply) => {
    let signals: NormalizedSignalV1[];
    try {
      signals = validateSignalsBody(request.body, config.maxSyncSignals);
    } catch (error) {
      return reply.code(400).send({ ok: false, error: error instanceof Error ? error.message : "invalid request" });
    }

    const started = Date.now();
    const facts = extractGraphFacts(signals);
    const timeoutMs = config.maxQueryTimeoutMs;
    try {
      await falkor.mergeFacts(facts, timeoutMs);
      const response: SyncResponse = {
        ok: true,
        signalsProcessed: facts.signals.length,
        nodesMerged:
          facts.signals.length +
          facts.sources.length +
          facts.entities.length +
          facts.regions.length +
          facts.categories.length +
          facts.watchlists.length,
        relationshipsMerged: relationCount(facts),
        durationMs: Date.now() - started
      };
      return response;
    } catch (error) {
      return reply.code(503).send({ ok: false, error: sanitizeError(error, config), durationMs: Date.now() - started });
    }
  });

  app.get<{ Params: { id: string } }>("/signal/:id/related", { preHandler: requireAuth }, async (request, reply) => {
    const started = Date.now();
    const limit = parsePositiveInteger(request.query && isRecord(request.query) ? request.query.limit : undefined, 100, config.maxResultRows);
    try {
      const result = await falkor.signalRelated(request.params.id, limit, config.maxQueryTimeoutMs);
      return { ok: true, rows: result.rows, stats: result.stats, durationMs: Date.now() - started };
    } catch (error) {
      return reply.code(503).send({ ok: false, error: sanitizeError(error, config), durationMs: Date.now() - started });
    }
  });

  app.get<{ Params: { id: string } }>("/watchlist/:id/blast-radius", { preHandler: requireAuth }, async (request, reply) => {
    const started = Date.now();
    const query = request.query && isRecord(request.query) ? request.query : {};
    const hops = parsePositiveInteger(query.hops, 3, 3);
    const limit = parsePositiveInteger(query.limit, 100, config.maxResultRows);
    try {
      const result = await falkor.watchlistBlastRadius(request.params.id, hops, limit, config.maxQueryTimeoutMs);
      return { ok: true, rows: result.rows, stats: result.stats, durationMs: Date.now() - started };
    } catch (error) {
      return reply.code(503).send({ ok: false, error: sanitizeError(error, config), durationMs: Date.now() - started });
    }
  });

  app.post("/map-context", { preHandler: requireAuth }, async (request, reply) => {
    let signalIds: string[];
    try {
      signalIds = validateSignalIdsBody(request.body, config.maxResultRows);
    } catch (error) {
      return reply.code(400).send({ ok: false, error: error instanceof Error ? error.message : "invalid request" });
    }

    const started = Date.now();
    try {
      const context = await falkor.mapContext(signalIds, Math.min(config.maxResultRows, 100), config.maxQueryTimeoutMs);
      return { ...context, durationMs: Date.now() - started };
    } catch (error) {
      return reply.code(503).send({ ok: false, error: sanitizeError(error, config), durationMs: Date.now() - started });
    }
  });

  const close = async () => {
    await app.close();
    await falkor.close();
  };

  process.once("SIGTERM", () => {
    close().finally(() => process.exit(0));
  });
  process.once("SIGINT", () => {
    close().finally(() => process.exit(0));
  });

  await app.listen({ host: config.host, port: config.port });
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
