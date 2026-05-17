# FalkorDB Graph Proxy

A small Fastify proxy for FalkorDB graph applications.

The proxy exposes HTTP endpoints for health checks, bounded Cypher queries, graph fact sync, vector index/search workflows, FalkorDB algorithms, and hybrid graph/vector context. It is designed for apps that should call a narrow HTTP API instead of connecting to FalkorDB directly from a browser, edge worker, or other constrained runtime.

## What This Provides

- Bearer-token auth for every endpoint except `GET /healthz`.
- Loopback-only default bind address.
- Bounded query timeouts, result rows, vector batch sizes, vector search `k`, and BFS traversal size.
- Read-only protection for `/cypher` and `/query` unless `readOnly: false` is explicitly provided.
- Vector helpers for index planning, index creation, embedding upsert, vector search, and similar-object lookup.
- Algorithm helpers for PageRank, weakly connected components, and BFS with bounded summaries.
- Response sanitization that avoids returning raw embedding arrays.

## Requirements

- Node.js 22 or newer.
- A reachable FalkorDB instance.
- A graph name in FalkorDB.

## Setup

```bash
npm install
cp .env.example .env
chmod 600 .env
```

Edit `.env` and set at least:

```bash
PROXY_AUTH_TOKEN=<long random token>
FALKORDB_HOST=<falkordb-host>
FALKORDB_PORT=6379
FALKORDB_USERNAME=<optional username>
FALKORDB_PASSWORD=<falkordb-password>
FALKORDB_GRAPH_NAME=osint_graph
FALKORDB_TLS=false
```

Optional browser origins are configured with a comma-separated list:

```bash
CORS_ORIGINS=http://localhost:5173,http://localhost:3000
```

Keep `.env` private. Do not commit it.

## Development

```bash
npm run typecheck
npm run build
npm run dev
```

Run the compiled service:

```bash
npm start
```

## Health Checks

Unauthenticated liveness:

```bash
curl http://127.0.0.1:8787/healthz
```

Authenticated FalkorDB health:

```bash
curl -H "Authorization: Bearer ${PROXY_AUTH_TOKEN}" \
  http://127.0.0.1:8787/health
```

## Cypher

Read-only query:

```bash
curl -X POST http://127.0.0.1:8787/cypher \
  -H "Authorization: Bearer ${PROXY_AUTH_TOKEN}" \
  -H "Content-Type: application/json" \
  --data '{"query":"MATCH (n) RETURN n LIMIT 5","readOnly":true}'
```

`/cypher` and `/query` default to `readOnly: true`. Set `readOnly: false` only for trusted callers and intentional writes.

## Vector Endpoints

- `GET /vector/health`
- `GET /vector/capacity-plan`
- `POST /vector/ensure-indexes?dryRun=true|false`
- `POST /vector/upsert`
- `POST /vector/search`
- `POST /vector/search-similar-object`

Default vector settings:

```bash
VECTOR_ENABLED=true
VECTOR_DIMENSION=1536
VECTOR_SIMILARITY=cosine
VECTOR_HNSW_M=16
VECTOR_HNSW_EF_CONSTRUCTION=200
VECTOR_HNSW_EF_RUNTIME=10
MAX_VECTOR_UPSERT=50
MAX_VECTOR_SEARCH_K=25
```

`/vector/upsert` updates existing nodes by default. It creates nodes only when `allowCreate: true` is provided either top-level or on an object in the request.

## Algorithm Endpoints

- `POST /algorithms/pagerank`
- `POST /algorithms/wcc`
- `POST /algorithms/bfs`

Algorithm responses are intentionally bounded. WCC returns component summaries, and BFS caps depth, nodes, and edges.

## Hybrid Context Endpoints

- `POST /intelligence/similar-patterns`
- `POST /intelligence/blast-radius`
- `POST /intelligence/context`

These endpoints combine bounded graph neighborhood and vector similarity context. They do not expose raw embeddings.

## Systemd Example

An example unit is included at `deploy/falkor-graph-proxy.service`.

Install flow:

```bash
npm run build
sudo useradd --system --home /opt/falkor-graph-proxy --shell /usr/sbin/nologin falkor-proxy
sudo mkdir -p /opt/falkor-graph-proxy
sudo cp -r . /opt/falkor-graph-proxy
sudo chown -R falkor-proxy:falkor-proxy /opt/falkor-graph-proxy
sudo install -m 0644 deploy/falkor-graph-proxy.service /etc/systemd/system/falkor-graph-proxy.service
sudo systemctl daemon-reload
sudo systemctl enable --now falkor-graph-proxy
```

## Security Notes

- Use a long random `PROXY_AUTH_TOKEN`.
- Bind to loopback by default and place a real TLS terminator or private network boundary in front of it.
- Do not expose unrestricted write-capable Cypher to untrusted clients.
- Do not commit `.env`, production hostnames, passwords, bearer tokens, or vector payload dumps.
