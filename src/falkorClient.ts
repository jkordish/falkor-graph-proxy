import { FalkorDB } from "falkordb";
import type { AppConfig, GraphFacts, JsonObject, JsonValue } from "./types.js";

interface FalkorGraphReply<T> {
  data?: T[];
  metadata?: unknown[];
  statistics?: unknown;
  stats?: unknown;
}

interface FalkorGraph {
  query<T = Record<string, unknown>>(
    query: string,
    options?: { params?: Record<string, unknown>; TIMEOUT?: number }
  ): Promise<FalkorGraphReply<T>>;
  memoryUsage?(): Promise<unknown>;
}

interface FalkorConnection {
  selectGraph(name: string): FalkorGraph;
  close(): Promise<void> | void;
  info?(section?: string): Promise<unknown>;
  on?(event: "error", listener: (err: Error) => void): void;
}

export interface QueryResult {
  rows: JsonValue[];
  stats: Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNumericArray(value: unknown): value is number[] {
  return Array.isArray(value) && value.every((item) => typeof item === "number" && Number.isFinite(item));
}

function isEmbeddingKey(key: string): boolean {
  const normalized = key.trim().toLowerCase().replace(/[^a-z0-9]+/g, "");
  return (
    normalized === "embedding" ||
    normalized === "vector" ||
    normalized.endsWith("embedding") ||
    normalized.endsWith("vector")
  );
}

function redactedEmbedding(value: unknown): JsonValue {
  return {
    redacted: true,
    kind: "vector",
    dimension: isNumericArray(value) ? value.length : null
  };
}

export function sanitizeValue(value: unknown, seen = new WeakSet<object>()): JsonValue {
  if (value === null || typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return value;
  }

  if (typeof value === "bigint") {
    return value.toString();
  }

  if (value instanceof Date) {
    return value.toISOString();
  }

  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, seen));
  }

  if (typeof value === "object") {
    if (seen.has(value)) {
      return "[circular]";
    }
    seen.add(value);

    const maybeJson = value as { toJSON?: () => unknown };
    if (typeof maybeJson.toJSON === "function") {
      return sanitizeValue(maybeJson.toJSON(), seen);
    }

    const output: Record<string, JsonValue> = {};
    for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
      output[key] =
        isNumericArray(nested) && (isEmbeddingKey(key) || nested.length >= 32)
          ? redactedEmbedding(nested)
          : sanitizeValue(nested, seen);
    }
    return output;
  }

  return String(value);
}

function replyStats(reply: FalkorGraphReply<unknown>): Record<string, unknown> {
  return {
    metadata: sanitizeValue(reply.metadata ?? []),
    statistics: sanitizeValue(reply.statistics ?? reply.stats ?? {})
  } as Record<string, unknown>;
}

function paramsForClient(params?: JsonObject): Record<string, unknown> | undefined {
  return params as Record<string, unknown> | undefined;
}

export function sanitizeError(error: unknown, config: AppConfig): string {
  const raw = error instanceof Error ? error.message : String(error);
  const secrets = [config.proxyAuthToken, config.falkorPassword].filter((value) => value.length > 0);
  let sanitized = raw;
  for (const secret of secrets) {
    sanitized = sanitized.split(secret).join("[redacted]");
  }

  return sanitized.slice(0, 500);
}

export class FalkorService {
  private client: FalkorConnection | null = null;
  private connecting: Promise<FalkorConnection> | null = null;

  constructor(private readonly config: AppConfig) {}

  isConfigured(): boolean {
    return this.config.falkorHost.trim().length > 0;
  }

  async close(): Promise<void> {
    const client = this.client;
    this.client = null;
    this.connecting = null;
    if (client) {
      await client.close();
    }
  }

  async healthCheck(): Promise<{ connected: boolean; error?: string }> {
    if (!this.isConfigured()) {
      return { connected: false, error: "FALKORDB_HOST is not configured" };
    }

    try {
      const graph = await this.graph();
      await graph.query("RETURN 1 AS ok", { TIMEOUT: Math.min(this.config.maxQueryTimeoutMs, 5000) });
      return { connected: true };
    } catch (error) {
      this.client = null;
      this.connecting = null;
      return { connected: false, error: sanitizeError(error, this.config) };
    }
  }

  async query(query: string, params: JsonObject | undefined, timeoutMs: number): Promise<QueryResult> {
    const graph = await this.graph();
    const reply = await graph.query(query, {
      params: paramsForClient(params),
      TIMEOUT: timeoutMs
    });

    return {
      rows: (reply.data ?? []).map((row) => sanitizeValue(row)),
      stats: replyStats(reply)
    };
  }

  async memoryUsage(): Promise<JsonValue> {
    const graph = await this.graph();
    if (typeof graph.memoryUsage !== "function") {
      throw new Error("GRAPH.MEMORY is not available in this FalkorDB client");
    }

    return sanitizeValue(await graph.memoryUsage());
  }

  async serverInfo(section?: string): Promise<JsonValue> {
    const client = await this.connection();
    if (typeof client.info !== "function") {
      throw new Error("FalkorDB INFO is not available in this client");
    }

    return sanitizeValue(await client.info(section));
  }

  async mergeFacts(facts: GraphFacts, timeoutMs: number): Promise<void> {
    const graph = await this.graph();
    const run = async (query: string, params: Record<string, unknown>) => {
      await graph.query(query, { params, TIMEOUT: timeoutMs });
    };

    if (facts.signals.length > 0) {
      await run(
        `
UNWIND $signals AS row
MERGE (s:Signal {id: row.id})
SET s.title = row.title,
    s.category = row.category,
    s.severity = row.severity,
    s.confidence = row.confidence,
    s.observed_at = row.observed_at,
    s.last_seen_at = row.last_seen_at,
    s.region = row.region,
    s.plottable = row.plottable
`,
        { signals: facts.signals }
      );
    }

    if (facts.sources.length > 0) {
      await run(
        `
UNWIND $sources AS row
MERGE (source:Source {id: row.id})
SET source.name = row.name,
    source.category = row.category,
    source.status = row.status
`,
        { sources: facts.sources }
      );
    }

    if (facts.entities.length > 0) {
      await run(
        `
UNWIND $entities AS row
MERGE (entity:Entity {id: row.id})
SET entity.type = row.type,
    entity.value = row.value,
    entity.normalized_value = row.normalized_value
`,
        { entities: facts.entities }
      );
    }

    if (facts.regions.length > 0) {
      await run(
        `
UNWIND $regions AS row
MERGE (region:Region {id: row.id})
SET region.name = row.name
`,
        { regions: facts.regions }
      );
    }

    if (facts.categories.length > 0) {
      await run(
        `
UNWIND $categories AS row
MERGE (category:Category {id: row.id})
SET category.name = row.name
`,
        { categories: facts.categories }
      );
    }

    if (facts.watchlists.length > 0) {
      await run(
        `
UNWIND $watchlists AS row
MERGE (watchlist:Watchlist {id: row.id})
SET watchlist.name = row.name
`,
        { watchlists: facts.watchlists }
      );
    }

    if (facts.signalSources.length > 0) {
      await run(
        `
UNWIND $rels AS row
MATCH (signal:Signal {id: row.signalId})
MATCH (source:Source {id: row.sourceId})
MERGE (signal)-[:FROM_SOURCE]->(source)
`,
        { rels: facts.signalSources }
      );
    }

    if (facts.signalEntities.length > 0) {
      await run(
        `
UNWIND $rels AS row
MATCH (signal:Signal {id: row.signalId})
MATCH (entity:Entity {id: row.entityId})
MERGE (signal)-[:MENTIONS]->(entity)
`,
        { rels: facts.signalEntities }
      );
    }

    if (facts.signalRegions.length > 0) {
      await run(
        `
UNWIND $rels AS row
MATCH (signal:Signal {id: row.signalId})
MATCH (region:Region {id: row.regionId})
MERGE (signal)-[:IN_REGION]->(region)
`,
        { rels: facts.signalRegions }
      );
    }

    if (facts.signalCategories.length > 0) {
      await run(
        `
UNWIND $rels AS row
MATCH (signal:Signal {id: row.signalId})
MATCH (category:Category {id: row.categoryId})
MERGE (signal)-[:IN_CATEGORY]->(category)
`,
        { rels: facts.signalCategories }
      );
    }

    if (facts.signalWatchlists.length > 0) {
      await run(
        `
UNWIND $rels AS row
MATCH (signal:Signal {id: row.signalId})
MATCH (watchlist:Watchlist {id: row.watchlistId})
MERGE (signal)-[:MATCHES_WATCHLIST]->(watchlist)
`,
        { rels: facts.signalWatchlists }
      );
    }
  }

  async signalRelated(signalId: string, limit: number, timeoutMs: number): Promise<QueryResult> {
    return this.query(
      `
MATCH (signal:Signal {id: $signalId})-[:MENTIONS]->(entity:Entity)
OPTIONAL MATCH (entity)<-[:MENTIONS]-(related:Signal)
WHERE related.id <> signal.id
RETURN entity.id AS entityId,
       entity.type AS entityType,
       entity.value AS entityValue,
       entity.normalized_value AS entityNormalizedValue,
       related.id AS relatedSignalId,
       related.title AS relatedSignalTitle,
       related.category AS relatedSignalCategory,
       related.severity AS relatedSignalSeverity
LIMIT ${limit}
`,
      { signalId },
      timeoutMs
    );
  }

  async watchlistBlastRadius(watchlistId: string, hops: number, limit: number, timeoutMs: number): Promise<QueryResult> {
    return this.query(
      `
MATCH (watchlist:Watchlist {id: $watchlistId})<-[:MATCHES_WATCHLIST]-(signal:Signal)
OPTIONAL MATCH path = (signal)-[*1..${hops}]-(node)
RETURN signal.id AS signalId,
       signal.title AS signalTitle,
       labels(node) AS nodeLabels,
       node.id AS nodeId,
       node.name AS nodeName,
       node.value AS nodeValue,
       length(path) AS hops
LIMIT ${limit}
`,
      { watchlistId },
      timeoutMs
    );
  }

  async mapContext(signalIds: string[], limit: number, timeoutMs: number): Promise<Record<string, JsonValue>> {
    const topEntities = await this.query(
      `
MATCH (signal:Signal)-[:MENTIONS]->(entity:Entity)
WHERE signal.id IN $signalIds
RETURN entity.id AS id, entity.type AS type, entity.value AS value, count(signal) AS count
ORDER BY count DESC
LIMIT ${limit}
`,
      { signalIds },
      timeoutMs
    );
    const topSources = await this.query(
      `
MATCH (signal:Signal)-[:FROM_SOURCE]->(source:Source)
WHERE signal.id IN $signalIds
RETURN source.id AS id, source.name AS name, count(signal) AS count
ORDER BY count DESC
LIMIT ${limit}
`,
      { signalIds },
      timeoutMs
    );
    const topCategories = await this.query(
      `
MATCH (signal:Signal)-[:IN_CATEGORY]->(category:Category)
WHERE signal.id IN $signalIds
RETURN category.id AS id, category.name AS name, count(signal) AS count
ORDER BY count DESC
LIMIT ${limit}
`,
      { signalIds },
      timeoutMs
    );
    const relatedCyberSignals = await this.query(
      `
MATCH (signal:Signal)-[:MENTIONS]->(entity:Entity)<-[:MENTIONS]-(related:Signal)
WHERE signal.id IN $signalIds
  AND NOT related.id IN $signalIds
  AND (related.region IS NULL OR related.plottable = false)
RETURN DISTINCT related.id AS id,
       related.title AS title,
       related.category AS category,
       related.severity AS severity,
       entity.id AS sharedEntityId,
       entity.value AS sharedEntityValue
LIMIT ${limit}
`,
      { signalIds },
      timeoutMs
    );
    const watchlistImpact = await this.query(
      `
MATCH (signal:Signal)-[:MATCHES_WATCHLIST]->(watchlist:Watchlist)
WHERE signal.id IN $signalIds
RETURN watchlist.id AS id, watchlist.name AS name, count(signal) AS count
ORDER BY count DESC
LIMIT ${limit}
`,
      { signalIds },
      timeoutMs
    );

    return {
      ok: true,
      topEntities: topEntities.rows,
      topSources: topSources.rows,
      topCategories: topCategories.rows,
      relatedNonGeographicCyberSignals: relatedCyberSignals.rows,
      watchlistImpact: watchlistImpact.rows,
      caveats: [
        "Graph context is derived from compact normalized signal facts only.",
        "This proxy does not sync raw observations or adjudicate intent, legality, or attribution."
      ]
    };
  }

  private async graph(): Promise<FalkorGraph> {
    if (!this.isConfigured()) {
      throw new Error("FALKORDB_HOST is not configured");
    }

    const client = await this.connection();
    return client.selectGraph(this.config.falkorGraphName);
  }

  private async connection(): Promise<FalkorConnection> {
    if (this.client) {
      return this.client;
    }

    if (this.connecting) {
      return this.connecting;
    }

    this.connecting = this.openConnection();
    try {
      this.client = await this.connecting;
      return this.client;
    } finally {
      this.connecting = null;
    }
  }

  private async openConnection(): Promise<FalkorConnection> {
    const options = {
      username: this.config.falkorUsername || undefined,
      password: this.config.falkorPassword || undefined,
      socket: {
        host: this.config.falkorHost,
        port: this.config.falkorPort,
        tls: this.config.falkorTls,
        connectTimeout: Math.min(this.config.maxQueryTimeoutMs, 5000)
      }
    };
    const client = (await FalkorDB.connect(options)) as FalkorConnection;
    client.on?.("error", () => {
      this.client = null;
      this.connecting = null;
    });
    return client;
  }
}
