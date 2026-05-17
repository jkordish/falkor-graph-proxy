export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonValue[] | { [key: string]: JsonValue };
export type JsonObject = { [key: string]: JsonValue };

export interface AppConfig {
  port: number;
  host: string;
  corsOrigins: string[];
  proxyAuthToken: string;
  falkorHost: string;
  falkorPort: number;
  falkorUsername: string;
  falkorPassword: string;
  falkorGraphName: string;
  falkorTls: boolean;
  maxQueryTimeoutMs: number;
  maxResultRows: number;
  maxSyncSignals: number;
  vectorEnabled: boolean;
  vectorDimension: number;
  vectorSimilarity: "cosine" | "euclidean";
  vectorHnswM: number;
  vectorHnswEfConstruction: number;
  vectorHnswEfRuntime: number;
  maxVectorUpsert: number;
  maxVectorSearchK: number;
  maxAlgorithmRows: number;
  maxBfsDepth: number;
  maxBfsNodes: number;
  maxBfsEdges: number;
  nodeEnv: string;
}

export interface CypherRequestBody {
  query: string;
  params?: JsonObject;
  readOnly?: boolean;
  timeoutMs?: number;
  maxRows?: number;
}

export interface NormalizedSignalSource {
  id?: string;
  name?: string;
  category?: string;
  status?: string;
}

export interface NormalizedSignalEntity {
  id?: string;
  value?: string;
  name?: string;
}

export interface NormalizedSignalWatchlist {
  id?: string;
  name?: string;
}

export interface NormalizedSignalV1 {
  id?: string;
  signal_id?: string;
  title?: string;
  summary?: string;
  category?: string;
  severity?: string | number;
  confidence?: string | number;
  observed_at?: string;
  last_seen_at?: string;
  region?: string;
  plottable?: boolean;
  source?: string | NormalizedSignalSource;
  source_id?: string;
  source_name?: string;
  entities?: Array<string | NormalizedSignalEntity>;
  tags?: string[];
  watchlists?: Array<string | NormalizedSignalWatchlist>;
  watchlist_ids?: string[];
}

export interface SignalFact {
  id: string;
  title: string | null;
  category: string | null;
  severity: string | number | null;
  confidence: string | number | null;
  observed_at: string | null;
  last_seen_at: string | null;
  region: string | null;
  plottable: boolean;
}

export interface SourceFact {
  id: string;
  name: string;
  category: string | null;
  status: string | null;
}

export interface EntityFact {
  id: string;
  type: "cve" | "ipv4" | "domain" | "entity";
  value: string;
  normalized_value: string;
}

export interface NamedFact {
  id: string;
  name: string;
}

export interface GraphFacts {
  signals: SignalFact[];
  sources: SourceFact[];
  entities: EntityFact[];
  regions: NamedFact[];
  categories: NamedFact[];
  watchlists: NamedFact[];
  signalSources: Array<{ signalId: string; sourceId: string }>;
  signalEntities: Array<{ signalId: string; entityId: string }>;
  signalRegions: Array<{ signalId: string; regionId: string }>;
  signalCategories: Array<{ signalId: string; categoryId: string }>;
  signalWatchlists: Array<{ signalId: string; watchlistId: string }>;
}

export interface SyncResponse {
  ok: true;
  signalsProcessed: number;
  nodesMerged: number;
  relationshipsMerged: number;
  durationMs: number;
}
