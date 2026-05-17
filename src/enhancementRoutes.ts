import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { FalkorService, sanitizeError } from "./falkorClient.js";
import type { AppConfig, JsonObject, JsonValue } from "./types.js";

type AuthPreHandler = (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>;

type JsonRecord = Record<string, JsonValue>;

interface VectorObjectInput {
  label: string;
  id: string;
  embedding: number[];
  model: string | null;
  source: string | null;
  allowCreate: boolean;
}

interface VectorSearchResult {
  id: string | null;
  labels: string[];
  display: JsonRecord;
  metadata: JsonRecord;
  hasEmbedding: boolean;
  embeddingDimension: number;
  rawScore: number;
  scoreDirection: "higher_is_better" | "lower_is_better";
  normalizedScore: number;
  similarityFunction: AppConfig["vectorSimilarity"];
}

class RequestValidationError extends Error {
  override name = "RequestValidationError";
}

const vectorBaseLabels = ["Signal", "Entity", "Finding", "Evidence", "Scenario"] as const;
const vectorOptionalLabels = ["FieldNote", "Board"] as const;

const allowedLabels = new Set<string>([
  ...vectorBaseLabels,
  ...vectorOptionalLabels,
  "Source",
  "Region",
  "Category",
  "Watchlist"
]);

const allowedRelationshipTypes = new Set<string>([
  "FROM_SOURCE",
  "MENTIONS",
  "IN_REGION",
  "IN_CATEGORY",
  "MATCHES_WATCHLIST",
  "RELATED_TO",
  "CORROBORATES",
  "SUPPORTS",
  "CONFLICTS_WITH",
  "DERIVED_FROM",
  "PART_OF",
  "OBSERVED_IN",
  "AFFECTS"
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isJsonRecord(value: JsonValue): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function rowsOf(result: { rows: JsonValue[] }): JsonRecord[] {
  return result.rows.filter(isJsonRecord);
}

function validationError(message: string): never {
  throw new RequestValidationError(message);
}

function errorStatus(error: unknown, fallback: number): number {
  return error instanceof RequestValidationError ? 400 : fallback;
}

function asNumber(value: JsonValue | undefined, fallback = 0): number {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value;
  }

  if (typeof value === "string" && value.trim().length > 0) {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) {
      return parsed;
    }
  }

  return fallback;
}

function asString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }

  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function stringList(value: JsonValue | undefined): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value.filter((item): item is string => typeof item === "string");
}

function parsePositiveInteger(value: unknown, fallback: number, max: number): number {
  const numeric = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(numeric) || numeric <= 0) {
    return fallback;
  }

  return Math.min(Math.floor(numeric), max);
}

function parseDryRun(query: unknown): boolean {
  if (!isRecord(query)) {
    return false;
  }

  const value = query.dryRun;
  if (typeof value === "boolean") {
    return value;
  }

  if (typeof value === "string") {
    return ["1", "true", "yes", "on"].includes(value.toLowerCase());
  }

  return false;
}

function requireBodyRecord(body: unknown): Record<string, unknown> {
  if (!isRecord(body)) {
    validationError("request body must be an object");
  }

  return body;
}

function validateObjectId(value: unknown): string {
  const id = asString(value);
  if (!id) {
    validationError("id must be a non-empty string");
  }

  if (id.length > 256 || /[\u0000-\u001f\u007f]/.test(id)) {
    validationError("id contains unsupported characters or exceeds 256 characters");
  }

  return id;
}

function validateLabel(value: unknown, options: { vectorOnly?: boolean } = {}): string {
  const label = asString(value);
  if (!label) {
    validationError("type must be a non-empty string");
  }

  const allowlist = options.vectorOnly
    ? new Set<string>([...vectorBaseLabels, ...vectorOptionalLabels])
    : allowedLabels;
  if (!allowlist.has(label)) {
    validationError(`unsupported type: ${label}`);
  }

  return label;
}

function validateRelationshipType(value: unknown): string | null {
  if (value === undefined || value === null || value === "") {
    return null;
  }

  const relationshipType = asString(value);
  if (!relationshipType) {
    validationError("relationshipType must be a string when provided");
  }

  if (!allowedRelationshipTypes.has(relationshipType)) {
    validationError(`unsupported relationshipType: ${relationshipType}`);
  }

  return relationshipType;
}

function validateVector(value: unknown, config: AppConfig): number[] {
  if (!Array.isArray(value)) {
    validationError("embedding must be an array");
  }

  if (value.length !== config.vectorDimension) {
    validationError(`embedding dimension must be ${config.vectorDimension}`);
  }

  const vector = value.map((item) => Number(item));
  if (!vector.every((item) => Number.isFinite(item))) {
    validationError("embedding must contain only finite numbers");
  }

  return vector;
}

function vectorDisabled(reply: FastifyReply, config: AppConfig) {
  return reply.code(409).send({
    ok: false,
    error: "vector support is disabled",
    vectorEnabled: config.vectorEnabled
  });
}

function queryError(reply: FastifyReply, error: unknown, config: AppConfig, started: number, code = 503) {
  return reply.code(code).send({
    ok: false,
    error: sanitizeError(error, config),
    durationMs: Date.now() - started
  });
}

function procedureString(value: string | null): string {
  return value === null ? "null" : `'${value}'`;
}

function listLiteral(values: string[]): string {
  return `[${values.map((value) => `'${value}'`).join(", ")}]`;
}

function wccConfigLiteral(nodeLabels: string[], relationshipTypes: string[]): string {
  const fields: string[] = [];
  if (nodeLabels.length > 0) {
    fields.push(`nodeLabels: ${listLiteral(nodeLabels)}`);
  }
  if (relationshipTypes.length > 0) {
    fields.push(`relationshipTypes: ${listLiteral(relationshipTypes)}`);
  }

  return fields.length > 0 ? `{${fields.join(", ")}}` : "null";
}

function selectedNodeReturn(): string {
  return `
       node.id AS id,
       labels(node) AS labels,
       node.title AS title,
       node.name AS name,
       node.value AS value,
       node.category AS category,
       node.severity AS severity,
       node.confidence AS confidence,
       node.region AS region,
       node.observed_at AS observedAt,
       node.last_seen_at AS lastSeenAt,
       node.embedding_dimension AS embeddingDimension,
       node.embedding_model AS embeddingModel,
       node.embedding_source AS embeddingSource,
       node.embedding_updated_at AS embeddingUpdatedAt`;
}

function displayFromRow(row: JsonRecord): JsonRecord {
  const display: JsonRecord = {};
  for (const key of ["title", "name", "value", "category", "severity", "confidence", "region", "observedAt", "lastSeenAt"]) {
    const value = row[key];
    if (value !== undefined && value !== null) {
      display[key] = value;
    }
  }

  return display;
}

function metadataFromRow(row: JsonRecord): JsonRecord {
  const metadata: JsonRecord = {};
  for (const key of ["embeddingModel", "embeddingSource", "embeddingUpdatedAt"]) {
    const value = row[key];
    if (value !== undefined && value !== null) {
      metadata[key] = value;
    }
  }

  return metadata;
}

function normalizeScore(rawScore: number, similarity: AppConfig["vectorSimilarity"]): number {
  if (similarity === "cosine") {
    return Math.max(0, Math.min(1, 1 - Math.max(0, rawScore) / 2));
  }

  return 1 / (1 + Math.max(0, rawScore));
}

function vectorSearchResult(row: JsonRecord, config: AppConfig): VectorSearchResult {
  const rawScore = asNumber(row.rawScore);
  const labels = stringList(row.labels);
  const id = typeof row.id === "string" ? row.id : null;
  const embeddingDimension = asNumber(row.embeddingDimension, config.vectorDimension);

  return {
    id,
    labels,
    display: displayFromRow(row),
    metadata: metadataFromRow(row),
    hasEmbedding: true,
    embeddingDimension,
    rawScore,
    scoreDirection: "lower_is_better",
    normalizedScore: normalizeScore(rawScore, config.vectorSimilarity),
    similarityFunction: config.vectorSimilarity
  };
}

async function fetchIndexes(falkor: FalkorService, config: AppConfig): Promise<JsonRecord[]> {
  const result = await falkor.query(
    `
CALL db.indexes()
YIELD label, properties, types, options, entitytype, status, info
RETURN label, properties, types, options, entitytype, status, info
`,
    undefined,
    Math.min(config.maxQueryTimeoutMs, 5000)
  );
  return rowsOf(result);
}

function indexTypes(row: JsonRecord): string[] {
  const types = row.types;
  if (typeof types === "string") {
    return [types.toUpperCase()];
  }
  if (isJsonRecord(types)) {
    return Object.values(types)
      .flatMap((type) => (Array.isArray(type) ? type : [type]))
      .filter((type): type is string => typeof type === "string")
      .map((type) => type.toUpperCase());
  }

  return stringList(types).map((type) => type.toUpperCase());
}

function indexProperties(row: JsonRecord): string[] {
  const properties = row.properties;
  if (typeof properties === "string") {
    return [properties];
  }

  return stringList(properties);
}

function indexOptionsForEmbedding(row: JsonRecord): JsonRecord | null {
  const options = row.options;
  if (!isJsonRecord(options)) {
    return null;
  }

  const embeddingOptions = options.embedding;
  if (isJsonRecord(embeddingOptions)) {
    return embeddingOptions;
  }

  return options;
}

function isVectorEmbeddingIndex(row: JsonRecord, label: string): boolean {
  return row.label === label && indexTypes(row).includes("VECTOR") && indexProperties(row).includes("embedding");
}

function vectorIndexCompatibility(row: JsonRecord, label: string, config: AppConfig): JsonRecord | null {
  if (!isVectorEmbeddingIndex(row, label)) {
    return null;
  }

  const options = indexOptionsForEmbedding(row);
  const status = typeof row.status === "string" ? row.status : null;
  const dimension = options ? asNumber(options.dimension, Number.NaN) : Number.NaN;
  const similarityFunction = typeof options?.similarityFunction === "string" ? options.similarityFunction : null;
  const mismatches: string[] = [];

  if (!Number.isFinite(dimension)) {
    mismatches.push("dimension_unavailable");
  } else if (dimension !== config.vectorDimension) {
    mismatches.push(`dimension:${dimension}`);
  }

  if (!similarityFunction) {
    mismatches.push("similarity_unavailable");
  } else if (similarityFunction !== config.vectorSimilarity) {
    mismatches.push(`similarity:${similarityFunction}`);
  }

  if (status && status !== "OPERATIONAL") {
    mismatches.push(`status:${status}`);
  }

  for (const [key, expected] of [
    ["M", config.vectorHnswM],
    ["efConstruction", config.vectorHnswEfConstruction],
    ["efRuntime", config.vectorHnswEfRuntime]
  ] as const) {
    const actual = options ? asNumber(options[key], Number.NaN) : Number.NaN;
    if (Number.isFinite(actual) && actual !== expected) {
      mismatches.push(`${key}:${actual}`);
    }
  }

  return {
    label,
    property: "embedding",
    status,
    compatible: mismatches.length === 0,
    mismatches,
    options: options ?? {}
  };
}

function vectorIndexForLabel(indexes: JsonRecord[], label: string, config: AppConfig): JsonRecord | null {
  for (const row of indexes) {
    const compatibility = vectorIndexCompatibility(row, label, config);
    if (compatibility) {
      return compatibility;
    }
  }

  return null;
}

async function labelCount(falkor: FalkorService, label: string, config: AppConfig): Promise<number> {
  const result = await falkor.query(
    `MATCH (node:${label}) RETURN count(node) AS count`,
    undefined,
    Math.min(config.maxQueryTimeoutMs, 5000)
  );
  return asNumber(rowsOf(result)[0]?.count);
}

async function plannedVectorLabels(falkor: FalkorService, config: AppConfig): Promise<string[]> {
  const labels: string[] = [...vectorBaseLabels];
  for (const label of vectorOptionalLabels) {
    if ((await labelCount(falkor, label, config)) > 0) {
      labels.push(label);
    }
  }

  return labels;
}

function capacityWarnings(counts: Record<string, number>, memoryAvailable: boolean, config: AppConfig): string[] {
  const warnings: string[] = [];
  const total = Object.values(counts).reduce((sum, count) => sum + count, 0);
  if (!memoryAvailable) {
    warnings.push("Graph memory usage could not be confirmed before vector index creation.");
  }
  if (total >= 100_000) {
    warnings.push("High node count detected; vector index creation may take noticeable time and memory.");
  }
  if (config.vectorDimension >= 1536 && total >= 25_000) {
    warnings.push("High-dimensional embeddings on this graph size may require a dedicated maintenance window.");
  }
  if (config.vectorHnswM > 32) {
    warnings.push("VECTOR_HNSW_M is above the usual balanced range and will increase memory usage.");
  }

  return warnings;
}

function indexWarnings(existing: JsonRecord[]): string[] {
  return existing.flatMap((index) => {
    const mismatches = Array.isArray(index.mismatches) ? index.mismatches : [];
    if (mismatches.length === 0) {
      return [];
    }

    return [`Existing vector index for ${index.label}.embedding is not compatible: ${mismatches.join(", ")}.`];
  });
}

async function vectorCapacityPlan(falkor: FalkorService, config: AppConfig) {
  const labels = await plannedVectorLabels(falkor, config);
  const counts: Record<string, number> = {};
  for (const label of labels) {
    counts[label] = await labelCount(falkor, label, config);
  }

  let memoryAvailable = false;
  let memory: JsonValue | null = null;
  try {
    memory = await falkor.memoryUsage();
    memoryAvailable = true;
  } catch {
    memoryAvailable = false;
  }

  const existingIndexes = await fetchIndexes(falkor, config).catch(() => []);
  const existing = labels
    .map((label) => vectorIndexForLabel(existingIndexes, label, config))
    .filter((index): index is JsonRecord => index !== null);
  const estimatedVectorBytes = Object.values(counts).reduce((sum, count) => {
    const vectorBytes = count * config.vectorDimension * 4;
    const graphBytes = count * config.vectorHnswM * 8;
    return sum + Math.round((vectorBytes + graphBytes) * 1.25);
  }, 0);

  return {
    labels,
    counts,
    settings: {
      dimension: config.vectorDimension,
      similarityFunction: config.vectorSimilarity,
      M: config.vectorHnswM,
      efConstruction: config.vectorHnswEfConstruction,
      efRuntime: config.vectorHnswEfRuntime
    },
    estimatedVectorBytes,
    memory,
    memoryAvailable,
    existing,
    planned: labels.filter((label) => !existing.some((index) => index.label === label)),
    warnings: [...capacityWarnings(counts, memoryAvailable, config), ...indexWarnings(existing)]
  };
}

function validateVectorObjects(body: unknown, config: AppConfig): { objects: VectorObjectInput[]; allowCreate: boolean } {
  const record = requireBodyRecord(body);
  const rawObjects = Array.isArray(record.objects) ? record.objects : [record.object ?? record];
  const allowCreate = record.allowCreate === true;

  if (rawObjects.length === 0) {
    validationError("objects must contain at least one object");
  }
  if (rawObjects.length > config.maxVectorUpsert) {
    validationError(`objects exceeds max of ${config.maxVectorUpsert}`);
  }

  return {
    allowCreate,
    objects: rawObjects.map((raw) => {
      if (!isRecord(raw)) {
        validationError("every vector object must be an object");
      }

      const label = validateLabel(raw.type ?? raw.label ?? raw.objectType, { vectorOnly: true });
      return {
        label,
        id: validateObjectId(raw.id),
        embedding: validateVector(raw.embedding ?? raw.vector, config),
        model: asString(raw.model ?? raw.embeddingModel),
        source: asString(raw.source ?? raw.embeddingSource),
        allowCreate: allowCreate || raw.allowCreate === true
      };
    })
  };
}

async function upsertVectorGroup(
  falkor: FalkorService,
  label: string,
  objects: VectorObjectInput[],
  config: AppConfig
): Promise<Array<{ id: string; type: string; status: string; hasEmbedding: boolean; embeddingDimension: number }>> {
  const existing = await falkor.query(
    `MATCH (node:${label}) WHERE node.id IN $ids RETURN node.id AS id`,
    { ids: objects.map((object) => object.id) } as JsonObject,
    config.maxQueryTimeoutMs
  );
  const existingIds = new Set(rowsOf(existing).map((row) => (typeof row.id === "string" ? row.id : "")).filter(Boolean));
  const createAllowed = objects.filter((object) => object.allowCreate);
  const updateOnly = objects.filter((object) => !object.allowCreate && existingIds.has(object.id));
  const updatedAt = new Date().toISOString();

  async function applyUpsert(upsertable: VectorObjectInput[], query: string): Promise<void> {
    if (upsertable.length === 0) {
      return;
    }

    await falkor.query(
      query,
      {
        objects: upsertable,
        dimension: config.vectorDimension,
        similarityFunction: config.vectorSimilarity,
        updatedAt
      } as unknown as JsonObject,
      config.maxQueryTimeoutMs
    );
  }

  await applyUpsert(
    createAllowed,
    `
UNWIND $objects AS row
MERGE (node:${label} {id: row.id})
ON CREATE SET node.created_by_proxy = true,
              node.proxy_created_at = $updatedAt
SET node.embedding = vecf32(row.embedding),
    node.embedding_dimension = $dimension,
    node.embedding_similarity_function = $similarityFunction,
    node.embedding_model = row.model,
    node.embedding_source = row.source,
    node.embedding_updated_at = $updatedAt
RETURN node.id AS id
`
  );

  await applyUpsert(
    updateOnly,
    `
UNWIND $objects AS row
MATCH (node:${label} {id: row.id})
SET node.embedding = vecf32(row.embedding),
    node.embedding_dimension = $dimension,
    node.embedding_similarity_function = $similarityFunction,
    node.embedding_model = row.model,
    node.embedding_source = row.source,
    node.embedding_updated_at = $updatedAt
RETURN node.id AS id
`
  );

  return objects.map((object) => ({
    id: object.id,
    type: label,
    status: existingIds.has(object.id) ? "updated" : object.allowCreate ? "created" : "skipped_missing_node",
    hasEmbedding: object.allowCreate || existingIds.has(object.id),
    embeddingDimension: config.vectorDimension
  }));
}

function validateSearchBody(body: unknown, config: AppConfig): { label: string; embedding: number[]; k: number } {
  const record = requireBodyRecord(body);
  return {
    label: validateLabel(record.type ?? record.label ?? record.objectType, { vectorOnly: true }),
    embedding: validateVector(record.embedding ?? record.vector, config),
    k: parsePositiveInteger(record.k ?? record.limit, Math.min(10, config.maxVectorSearchK), config.maxVectorSearchK)
  };
}

function validateSimilarObjectBody(body: unknown, config: AppConfig) {
  const record = requireBodyRecord(body);
  return {
    label: validateLabel(record.type ?? record.label ?? record.objectType, { vectorOnly: true }),
    id: validateObjectId(record.id),
    k: parsePositiveInteger(record.k ?? record.limit, Math.min(10, config.maxVectorSearchK), config.maxVectorSearchK),
    excludeSelf: record.excludeSelf !== false
  };
}

async function runVectorSearch(
  falkor: FalkorService,
  label: string,
  embedding: number[],
  k: number,
  config: AppConfig,
  excludeId: string | null = null
): Promise<VectorSearchResult[]> {
  const result = await falkor.query(
    `
CALL db.idx.vector.queryNodes('${label}', 'embedding', ${k}, vecf32($embedding))
YIELD node, score
WHERE $excludeId IS NULL OR node.id <> $excludeId
RETURN ${selectedNodeReturn()},
       score AS rawScore
ORDER BY score ASC
LIMIT ${k}
`,
    { embedding, excludeId } as unknown as JsonObject,
    config.maxQueryTimeoutMs
  );

  return rowsOf(result).map((row) => vectorSearchResult(row, config));
}

async function runSimilarObjectSearch(
  falkor: FalkorService,
  label: string,
  id: string,
  k: number,
  excludeSelf: boolean,
  config: AppConfig
): Promise<{ sourceFound: boolean; sourceHasEmbedding: boolean; results: VectorSearchResult[] }> {
  const result = await falkor.query(
    `
MATCH (source:${label} {id: $id})
WITH source
WHERE source.embedding IS NOT NULL
CALL db.idx.vector.queryNodes('${label}', 'embedding', ${excludeSelf ? k + 1 : k}, source.embedding)
YIELD node, score
WHERE $excludeSelf = false OR node.id <> $id
RETURN ${selectedNodeReturn()},
       score AS rawScore
ORDER BY score ASC
LIMIT ${k}
`,
    { id, excludeSelf } as unknown as JsonObject,
    config.maxQueryTimeoutMs
  );
  const rows = rowsOf(result);

  if (rows.length > 0) {
    return { sourceFound: true, sourceHasEmbedding: true, results: rows.map((row) => vectorSearchResult(row, config)) };
  }

  const source = await falkor.query(
    `MATCH (source:${label} {id: $id})
RETURN source.id AS id,
       source.embedding IS NOT NULL AS hasEmbedding,
       source.embedding_dimension AS embeddingDimension
LIMIT 1`,
    { id } as JsonObject,
    config.maxQueryTimeoutMs
  );
  const sourceRows = rowsOf(source);
  return {
    sourceFound: sourceRows.length > 0,
    sourceHasEmbedding: sourceRows.some((row) => row.hasEmbedding === true),
    results: []
  };
}

function validatePageRankBody(body: unknown, config: AppConfig) {
  const record = body === undefined ? {} : requireBodyRecord(body);
  return {
    label: record.label === undefined || record.label === null ? null : validateLabel(record.label),
    relationshipType: validateRelationshipType(record.relationshipType),
    limit: parsePositiveInteger(record.limit, 25, Math.min(config.maxAlgorithmRows, config.maxResultRows))
  };
}

function validateWccBody(body: unknown, config: AppConfig) {
  const record = body === undefined ? {} : requireBodyRecord(body);
  const nodeLabels = Array.isArray(record.nodeLabels)
    ? record.nodeLabels.map((label) => validateLabel(label))
    : record.label === undefined || record.label === null
      ? []
      : [validateLabel(record.label)];
  const relationshipTypes = Array.isArray(record.relationshipTypes)
    ? record.relationshipTypes.map((relationshipType) => {
        const validated = validateRelationshipType(relationshipType);
        if (validated === null) {
          validationError("relationshipTypes cannot include null");
        }
        return validated;
      })
    : record.relationshipType === undefined || record.relationshipType === null
      ? []
      : [validateRelationshipType(record.relationshipType)].filter((value): value is string => value !== null);

  return {
    nodeLabels: [...new Set(nodeLabels)],
    relationshipTypes: [...new Set(relationshipTypes)],
    limit: parsePositiveInteger(record.limit, 10, Math.min(100, config.maxAlgorithmRows)),
    rawLimit: Math.min(config.maxAlgorithmRows, parsePositiveInteger(record.rawLimit, config.maxAlgorithmRows, config.maxAlgorithmRows))
  };
}

function validateBfsBody(body: unknown, config: AppConfig) {
  const record = requireBodyRecord(body);
  return {
    label: validateLabel(record.type ?? record.label ?? record.objectType),
    id: validateObjectId(record.id),
    relationshipType: validateRelationshipType(record.relationshipType),
    depth: parsePositiveInteger(record.depth ?? record.hops, 2, config.maxBfsDepth),
    nodeLimit: parsePositiveInteger(record.nodeLimit ?? record.limit, Math.min(50, config.maxBfsNodes), config.maxBfsNodes),
    edgeLimit: parsePositiveInteger(record.edgeLimit, Math.min(100, config.maxBfsEdges), config.maxBfsEdges)
  };
}

async function runPageRank(falkor: FalkorService, input: ReturnType<typeof validatePageRankBody>, config: AppConfig) {
  const result = await falkor.query(
    `
CALL algo.pageRank(${procedureString(input.label)}, ${procedureString(input.relationshipType)})
YIELD node, score
RETURN ${selectedNodeReturn()},
       score AS score
ORDER BY score DESC
LIMIT ${input.limit}
`,
    undefined,
    config.maxQueryTimeoutMs
  );

  return rowsOf(result).map((row) => ({
    id: typeof row.id === "string" ? row.id : null,
    labels: stringList(row.labels),
    score: asNumber(row.score),
    display: displayFromRow(row),
    metadata: metadataFromRow(row)
  }));
}

function summarizeWccRows(rows: JsonRecord[], limit: number, truncated: boolean) {
  const components = new Map<string, JsonRecord[]>();
  for (const row of rows) {
    const componentId = String(row.componentId ?? "unknown");
    const group = components.get(componentId) ?? [];
    group.push(row);
    components.set(componentId, group);
  }

  const summaries = [...components.entries()]
    .map(([componentId, componentRows]) => {
      const labelCounts: Record<string, number> = {};
      const topEntities: JsonRecord[] = [];
      let sourceCount = 0;
      let latestActivity: string | null = null;
      let topSeverity: JsonValue = null;
      let watchlistHits = 0;

      for (const row of componentRows) {
        const labels = stringList(row.labels);
        for (const label of labels) {
          labelCounts[label] = (labelCounts[label] ?? 0) + 1;
        }
        if (labels.includes("Entity") && topEntities.length < 5) {
          topEntities.push({
            id: row.id ?? null,
            value: row.value ?? null,
            name: row.name ?? null
          });
        }
        if (labels.includes("Source")) {
          sourceCount += 1;
        }
        if (labels.includes("Watchlist")) {
          watchlistHits += 1;
        }
        const activity = typeof row.lastSeenAt === "string" ? row.lastSeenAt : typeof row.observedAt === "string" ? row.observedAt : null;
        if (activity && (!latestActivity || activity > latestActivity)) {
          latestActivity = activity;
        }
        if (row.severity !== undefined && row.severity !== null && topSeverity === null) {
          topSeverity = row.severity;
        }
      }

      return {
        componentId,
        nodeCount: componentRows.length,
        labelCounts,
        topEntities,
        topSeverity,
        sourceCount,
        latestActivity,
        watchlistHits
      };
    })
    .sort((left, right) => right.nodeCount - left.nodeCount)
    .slice(0, limit);

  const caveats = [
    "WCC summaries are bounded and omit raw node dumps.",
    ...(truncated ? ["WCC input rows were capped; component summaries may be partial."] : [])
  ];

  return { summaries, caveats };
}

async function runWcc(falkor: FalkorService, input: ReturnType<typeof validateWccBody>, config: AppConfig) {
  const configLiteral = wccConfigLiteral(input.nodeLabels, input.relationshipTypes);
  const query = (procedureName: "algo.WCC" | "algo.wcc") => `
CALL ${procedureName}(${configLiteral})
YIELD node, componentId
RETURN componentId,
       ${selectedNodeReturn()}
LIMIT ${input.rawLimit + 1}
`;

  let procedureName: "algo.WCC" | "algo.wcc" = "algo.WCC";
  let result;
  try {
    result = await falkor.query(query(procedureName), undefined, config.maxQueryTimeoutMs);
  } catch (error) {
    procedureName = "algo.wcc";
    result = await falkor.query(query(procedureName), undefined, config.maxQueryTimeoutMs);
  }

  const allRows = rowsOf(result);
  const truncated = allRows.length > input.rawLimit;
  return {
    procedureName,
    ...summarizeWccRows(allRows.slice(0, input.rawLimit), input.limit, truncated)
  };
}

async function runBfs(falkor: FalkorService, input: ReturnType<typeof validateBfsBody>, config: AppConfig) {
  const relationship = procedureString(input.relationshipType);
  const params = { id: input.id } as JsonObject;
  const seedRows = rowsOf(
    await falkor.query(
      `
MATCH (node:${input.label} {id: $id})
RETURN ${selectedNodeReturn()}
LIMIT 1
`,
      params,
      config.maxQueryTimeoutMs
    )
  );

  if (seedRows.length === 0) {
    return {
      seed: { type: input.label, id: input.id },
      sourceFound: false,
      depth: input.depth,
      relationshipType: input.relationshipType,
      totalNodes: 0,
      totalEdges: 0,
      nodes: [],
      edges: [],
      truncated: false,
      caveats: [
        "Seed node was not found.",
        "BFS is capped by depth, node count, and edge count."
      ]
    };
  }

  const nodeRows = rowsOf(
    await falkor.query(
      `
MATCH (source:${input.label} {id: $id})
CALL algo.bfs(source, ${input.depth}, ${relationship})
YIELD nodes, edges
WITH nodes, edges, size(nodes) AS totalNodes, size(edges) AS totalEdges
UNWIND nodes AS node
RETURN totalNodes,
       totalEdges,
       ${selectedNodeReturn()}
LIMIT ${input.nodeLimit + 1}
`,
      params,
      config.maxQueryTimeoutMs
    )
  );

  const edgeRows = rowsOf(
    await falkor.query(
      `
MATCH (source:${input.label} {id: $id})
CALL algo.bfs(source, ${input.depth}, ${relationship})
YIELD edges
UNWIND edges AS edge
RETURN type(edge) AS type,
       startNode(edge).id AS sourceId,
       endNode(edge).id AS targetId
LIMIT ${input.edgeLimit + 1}
`,
      params,
      config.maxQueryTimeoutMs
    )
  );

  const totalNodes = nodeRows.length > 0 ? asNumber(nodeRows[0]?.totalNodes) : 0;
  const totalEdges = nodeRows.length > 0 ? asNumber(nodeRows[0]?.totalEdges) : edgeRows.length;
  const nodeSourceRows = nodeRows.length > 0 ? nodeRows : seedRows;
  const nodes = nodeSourceRows.slice(0, input.nodeLimit).map((row) => ({
    id: typeof row.id === "string" ? row.id : null,
    labels: stringList(row.labels),
    display: displayFromRow(row),
    metadata: metadataFromRow(row)
  }));
  const edges = edgeRows.slice(0, input.edgeLimit).map((row) => ({
    type: typeof row.type === "string" ? row.type : null,
    sourceId: typeof row.sourceId === "string" ? row.sourceId : null,
    targetId: typeof row.targetId === "string" ? row.targetId : null
  }));

  return {
    seed: { type: input.label, id: input.id },
    sourceFound: true,
    depth: input.depth,
    relationshipType: input.relationshipType,
    totalNodes: Math.max(totalNodes, nodes.length),
    totalEdges,
    nodes,
    edges,
    truncated: totalNodes > input.nodeLimit || totalEdges > input.edgeLimit,
    caveats: [
      "BFS is capped by depth, node count, and edge count.",
      ...(totalNodes > input.nodeLimit || totalEdges > input.edgeLimit ? ["Traversal results were truncated."] : [])
    ]
  };
}

async function signalCorroboration(falkor: FalkorService, sourceId: string | null, candidateIds: string[], config: AppConfig) {
  if (!sourceId || candidateIds.length === 0) {
    return new Map<string, JsonRecord>();
  }

  const result = await falkor.query(
    `
MATCH (source:Signal {id: $sourceId})-[:MENTIONS]->(entity:Entity)<-[:MENTIONS]-(candidate:Signal)
WHERE candidate.id IN $candidateIds
RETURN candidate.id AS id,
       collect(DISTINCT entity.value)[0..5] AS sharedEntities,
       count(DISTINCT entity) AS sharedEntityCount
`,
    { sourceId, candidateIds } as JsonObject,
    config.maxQueryTimeoutMs
  );

  return new Map(rowsOf(result).map((row) => [typeof row.id === "string" ? row.id : "", row]));
}

async function probe(config: AppConfig, name: string, run: () => Promise<unknown>) {
  const started = Date.now();
  try {
    await run();
    return { name, supported: true, durationMs: Date.now() - started };
  } catch (error) {
    return {
      name,
      supported: false,
      error: sanitizeError(error, config),
      durationMs: Date.now() - started
    };
  }
}

async function capabilities(falkor: FalkorService, config: AppConfig) {
  const probeTimeout = Math.min(config.maxQueryTimeoutMs, 5000);
  const probes = await Promise.all([
    probe(config, "db.indexes", () => falkor.query("CALL db.indexes() YIELD label RETURN count(label) AS count", undefined, probeTimeout)),
    probe(config, "vector.vecf32", () => falkor.query("RETURN vecf32([0.0]) AS probe", undefined, probeTimeout)),
    probe(config, "vector.queryNodes", () =>
      falkor.query(
        `CALL db.idx.vector.queryNodes('Signal', 'embedding', 1, vecf32($embedding)) YIELD node, score RETURN score LIMIT 1`,
        { embedding: Array.from({ length: config.vectorDimension }, () => 0) } as JsonObject,
        probeTimeout
      )
    ),
    probe(config, "algo.pageRank", () =>
      falkor.query("CALL algo.pageRank(null, null) YIELD node, score RETURN score LIMIT 1", undefined, probeTimeout)
    ),
    probe(config, "algo.WCC", () => falkor.query("CALL algo.WCC(null) YIELD node, componentId RETURN componentId LIMIT 1", undefined, probeTimeout)),
    probe(config, "algo.wcc", () => falkor.query("CALL algo.wcc(null) YIELD node, componentId RETURN componentId LIMIT 1", undefined, probeTimeout)),
    probe(config, "algo.bfs", () =>
      falkor.query(
        "MATCH (node) WITH node LIMIT 1 CALL algo.bfs(node, 1, null) YIELD nodes, edges RETURN size(nodes) AS nodes LIMIT 1",
        undefined,
        probeTimeout
      )
    ),
    probe(config, "GRAPH.MEMORY", () => falkor.memoryUsage())
  ]);

  let version: JsonValue | null = null;
  try {
    version = await falkor.serverInfo("server");
  } catch {
    version = null;
  }

  const wccProbe = probes.find((item) => item.name === "algo.WCC" && item.supported)
    ? "algo.WCC"
    : probes.find((item) => item.name === "algo.wcc" && item.supported)
      ? "algo.wcc"
      : null;

  return {
    ok: true,
    graphName: config.falkorGraphName,
    vector: {
      enabled: config.vectorEnabled,
      dimension: config.vectorDimension,
      similarityFunction: config.vectorSimilarity,
      hnsw: {
        M: config.vectorHnswM,
        efConstruction: config.vectorHnswEfConstruction,
        efRuntime: config.vectorHnswEfRuntime
      }
    },
    limits: {
      maxQueryTimeoutMs: config.maxQueryTimeoutMs,
      maxVectorUpsert: config.maxVectorUpsert,
      maxVectorSearchK: config.maxVectorSearchK,
      maxAlgorithmRows: config.maxAlgorithmRows,
      maxBfsDepth: config.maxBfsDepth,
      maxBfsNodes: config.maxBfsNodes,
      maxBfsEdges: config.maxBfsEdges
    },
    probes,
    algorithms: {
      pageRank: probes.find((item) => item.name === "algo.pageRank")?.supported ?? false,
      wcc: wccProbe,
      bfs: probes.find((item) => item.name === "algo.bfs")?.supported ?? false
    },
    version
  };
}

export function registerEnhancementRoutes(
  app: FastifyInstance,
  falkor: FalkorService,
  config: AppConfig,
  requireAuth: AuthPreHandler
) {
  const auth = { preHandler: requireAuth };

  app.get("/capabilities", auth, async (_request, reply) => {
    const started = Date.now();
    try {
      return { ...(await capabilities(falkor, config)), durationMs: Date.now() - started };
    } catch (error) {
      return queryError(reply, error, config, started);
    }
  });

  app.get("/memory", auth, async (_request, _reply) => {
    try {
      return {
        ok: true,
        status: "available",
        supported: true,
        graphName: config.falkorGraphName,
        memory: await falkor.memoryUsage()
      };
    } catch (error) {
      return {
        ok: true,
        status: "degraded",
        supported: false,
        graphName: config.falkorGraphName,
        reason: sanitizeError(error, config)
      };
    }
  });

  app.get("/vector/health", auth, async (_request, reply) => {
    const started = Date.now();
    try {
      const indexes = await fetchIndexes(falkor, config).catch(() => []);
      const labels = await plannedVectorLabels(falkor, config).catch(() => [...vectorBaseLabels]);
      return {
        ok: true,
        vectorEnabled: config.vectorEnabled,
        graphName: config.falkorGraphName,
        dimension: config.vectorDimension,
        similarityFunction: config.vectorSimilarity,
        indexes: labels.map((label) => {
          const compatibility = vectorIndexForLabel(indexes, label, config);
          return {
            label,
            property: "embedding",
            present: compatibility !== null,
            compatible: compatibility?.compatible ?? false,
            mismatches: compatibility?.mismatches ?? [],
            options: compatibility?.options ?? null
          };
        }),
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started);
    }
  });

  app.get("/vector/capacity-plan", auth, async (_request, reply) => {
    const started = Date.now();
    try {
      return {
        ok: true,
        graphName: config.falkorGraphName,
        ...(await vectorCapacityPlan(falkor, config)),
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started);
    }
  });

  app.post("/vector/ensure-indexes", auth, async (request, reply) => {
    if (!config.vectorEnabled) {
      return vectorDisabled(reply, config);
    }

    const started = Date.now();
    const dryRun = parseDryRun(request.query);
    try {
      const plan = await vectorCapacityPlan(falkor, config);
      const existingIndexes = await fetchIndexes(falkor, config);
      const planned: JsonRecord[] = [];
      const existing: JsonRecord[] = [];
      const skipped: JsonRecord[] = [];
      const warnings = [...plan.warnings];

      for (const label of plan.labels) {
        const compatibility = vectorIndexForLabel(existingIndexes, label, config);
        if (compatibility?.compatible === true) {
          existing.push(compatibility);
          continue;
        }
        if (compatibility) {
          skipped.push({ ...compatibility, reason: "incompatible_existing_index" });
          warnings.push(`Skipped ${label}.embedding because an incompatible vector index already exists.`);
          continue;
        }

        const indexPlan = { label, property: "embedding" };
        planned.push(indexPlan);
        if (dryRun) {
          skipped.push({ ...indexPlan, reason: "dry_run" });
          continue;
        }

        await falkor.query(
          `
CREATE VECTOR INDEX FOR (node:${label}) ON (node.embedding)
OPTIONS {dimension:${config.vectorDimension}, similarityFunction:'${config.vectorSimilarity}', M:${config.vectorHnswM}, efConstruction:${config.vectorHnswEfConstruction}, efRuntime:${config.vectorHnswEfRuntime}}
`,
          undefined,
          config.maxQueryTimeoutMs
        );
      }

      return {
        ok: true,
        dryRun,
        planned,
        existing,
        skipped,
        warnings,
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started);
    }
  });

  app.post("/vector/upsert", auth, async (request, reply) => {
    if (!config.vectorEnabled) {
      return vectorDisabled(reply, config);
    }

    const started = Date.now();
    try {
      const input = validateVectorObjects(request.body, config);
      const grouped = new Map<string, VectorObjectInput[]>();
      for (const object of input.objects) {
        const group = grouped.get(object.label) ?? [];
        group.push(object);
        grouped.set(object.label, group);
      }

      const results = [];
      for (const [label, objects] of grouped.entries()) {
        results.push(...(await upsertVectorGroup(falkor, label, objects, config)));
      }

      return {
        ok: true,
        allowCreate: input.objects.some((object) => object.allowCreate),
        results,
        summary: {
          updated: results.filter((result) => result.status === "updated").length,
          created: results.filter((result) => result.status === "created").length,
          skippedMissingNode: results.filter((result) => result.status === "skipped_missing_node").length
        },
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 503));
    }
  });

  app.post("/vector/search", auth, async (request, reply) => {
    if (!config.vectorEnabled) {
      return vectorDisabled(reply, config);
    }

    const started = Date.now();
    try {
      const input = validateSearchBody(request.body, config);
      return {
        ok: true,
        type: input.label,
        k: input.k,
        results: await runVectorSearch(falkor, input.label, input.embedding, input.k, config),
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 503));
    }
  });

  app.post("/vector/search-similar-object", auth, async (request, reply) => {
    if (!config.vectorEnabled) {
      return vectorDisabled(reply, config);
    }

    const started = Date.now();
    try {
      const input = validateSimilarObjectBody(request.body, config);
      return {
        ok: true,
        type: input.label,
        id: input.id,
        k: input.k,
        ...(await runSimilarObjectSearch(falkor, input.label, input.id, input.k, input.excludeSelf, config)),
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 503));
    }
  });

  app.post("/algorithms/pagerank", auth, async (request, reply) => {
    const started = Date.now();
    try {
      const input = validatePageRankBody(request.body, config);
      return {
        ok: true,
        label: input.label,
        relationshipType: input.relationshipType,
        results: await runPageRank(falkor, input, config),
        caveats: ["PageRank results are bounded and include selected node display fields only."],
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 501));
    }
  });

  app.post("/algorithms/wcc", auth, async (request, reply) => {
    const started = Date.now();
    try {
      const input = validateWccBody(request.body, config);
      return {
        ok: true,
        nodeLabels: input.nodeLabels,
        relationshipTypes: input.relationshipTypes,
        ...(await runWcc(falkor, input, config)),
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 501));
    }
  });

  app.post("/algorithms/bfs", auth, async (request, reply) => {
    const started = Date.now();
    try {
      return {
        ok: true,
        ...(await runBfs(falkor, validateBfsBody(request.body, config), config)),
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 501));
    }
  });

  app.post("/intelligence/similar-patterns", auth, async (request, reply) => {
    if (!config.vectorEnabled) {
      return vectorDisabled(reply, config);
    }

    const started = Date.now();
    try {
      const record = requireBodyRecord(request.body);
      const label = validateLabel(record.type ?? record.label ?? record.objectType, { vectorOnly: true });
      const k = parsePositiveInteger(record.k ?? record.limit, Math.min(10, config.maxVectorSearchK), config.maxVectorSearchK);
      const seedId = record.id === undefined ? null : validateObjectId(record.id);
      const results =
        seedId === null
          ? await runVectorSearch(falkor, label, validateVector(record.embedding ?? record.vector, config), k, config)
          : (await runSimilarObjectSearch(falkor, label, seedId, k, true, config)).results;
      const corroboration = await signalCorroboration(
        falkor,
        label === "Signal" ? seedId : null,
        results.map((result) => result.id).filter((id): id is string => typeof id === "string"),
        config
      );

      return {
        ok: true,
        seed: seedId ? { type: label, id: seedId } : { type: label, embeddingProvided: true },
        results: results.map((result) => {
          const detail = result.id ? corroboration.get(result.id) : undefined;
          return {
            ...result,
            explanation: {
              vectorScore: result.normalizedScore,
              sharedEntityCount: asNumber(detail?.sharedEntityCount),
              sharedEntities: detail?.sharedEntities ?? [],
              bounded: true
            }
          };
        }),
        caveats: [
          "Hybrid pattern matches combine vector similarity with bounded graph corroboration when available.",
          "Embeddings are not returned by this endpoint."
        ],
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 503));
    }
  });

  app.post("/intelligence/blast-radius", auth, async (request, reply) => {
    const started = Date.now();
    try {
      const bfsInput = validateBfsBody(request.body, config);
      let similar: VectorSearchResult[] = [];
      if (config.vectorEnabled && new Set<string>([...vectorBaseLabels, ...vectorOptionalLabels]).has(bfsInput.label)) {
        try {
          similar = (await runSimilarObjectSearch(falkor, bfsInput.label, bfsInput.id, Math.min(5, config.maxVectorSearchK), true, config)).results;
        } catch {
          similar = [];
        }
      }

      return {
        ok: true,
        graph: await runBfs(falkor, bfsInput, config),
        similar,
        caveats: [
          "Blast radius is bounded by BFS limits and optional vector similarity.",
          "This endpoint provides context only and does not adjudicate intent, legality, or attribution."
        ],
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 503));
    }
  });

  app.post("/intelligence/context", auth, async (request, reply) => {
    const started = Date.now();
    try {
      const record = requireBodyRecord(request.body);
      if (Array.isArray(record.signalIds)) {
        const signalIds = record.signalIds.map((id) => validateObjectId(id)).slice(0, config.maxResultRows);
        return {
          ...(await falkor.mapContext(signalIds, Math.min(config.maxResultRows, 100), config.maxQueryTimeoutMs)),
          durationMs: Date.now() - started
        };
      }

      const bfsInput = validateBfsBody(request.body, config);
      return {
        ok: true,
        graph: await runBfs(falkor, bfsInput, config),
        caveats: [
          "Context is bounded and excludes raw embeddings.",
          "This proxy does not make trading recommendations or attribution judgments."
        ],
        durationMs: Date.now() - started
      };
    } catch (error) {
      return queryError(reply, error, config, started, errorStatus(error, 503));
    }
  });
}
