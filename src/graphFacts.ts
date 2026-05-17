import type {
  EntityFact,
  GraphFacts,
  NamedFact,
  NormalizedSignalEntity,
  NormalizedSignalSource,
  NormalizedSignalV1,
  NormalizedSignalWatchlist,
  SignalFact,
  SourceFact
} from "./types.js";

const cveRegex = /CVE-\d{4}-\d{4,}/gi;
const ipv4CandidateRegex = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const domainCandidateRegex = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi;
const exactDomainRegex = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function compactString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }

  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function normalizeIdPart(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._:-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 160);
}

function namedFact(prefix: string, value: unknown): NamedFact | null {
  const name = compactString(value);
  if (!name) {
    return null;
  }

  const idPart = normalizeIdPart(name);
  if (!idPart) {
    return null;
  }

  return { id: `${prefix}:${idPart}`, name };
}

function isValidIpv4(value: string): boolean {
  const parts = value.split(".");
  return (
    parts.length === 4 &&
    parts.every((part) => {
      if (!/^\d{1,3}$/.test(part)) {
        return false;
      }

      const octet = Number(part);
      return Number.isInteger(octet) && octet >= 0 && octet <= 255;
    })
  );
}

function entityFromValue(rawValue: unknown): EntityFact | null {
  const value = compactString(rawValue);
  if (!value) {
    return null;
  }

  const cveMatch = value.match(/^CVE-\d{4}-\d{4,}$/i);
  if (cveMatch) {
    const normalized = cveMatch[0].toUpperCase();
    return {
      id: `entity:cve:${normalized}`,
      type: "cve",
      value,
      normalized_value: normalized
    };
  }

  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) && isValidIpv4(value)) {
    return {
      id: `entity:ipv4:${value}`,
      type: "ipv4",
      value,
      normalized_value: value
    };
  }

  if (exactDomainRegex.test(value)) {
    const normalized = value.toLowerCase();
    return {
      id: `entity:domain:${normalized}`,
      type: "domain",
      value,
      normalized_value: normalized
    };
  }

  const normalized = value.toLowerCase();
  const idPart = normalizeIdPart(normalized);
  if (!idPart) {
    return null;
  }

  return {
    id: `entity:entity:${idPart}`,
    type: "entity",
    value,
    normalized_value: normalized
  };
}

function sourceFact(signal: NormalizedSignalV1): SourceFact | null {
  if (typeof signal.source === "string") {
    const name = compactString(signal.source);
    if (!name) {
      return null;
    }

    return {
      id: `source:${normalizeIdPart(signal.source_id || name)}`,
      name,
      category: null,
      status: null
    };
  }

  const source = signal.source as NormalizedSignalSource | undefined;
  const fallbackName = compactString(signal.source_name);
  const name = compactString(source?.name) || fallbackName;
  const rawId = compactString(source?.id) || compactString(signal.source_id) || name;
  if (!name || !rawId) {
    return null;
  }

  return {
    id: `source:${normalizeIdPart(rawId)}`,
    name,
    category: compactString(source?.category),
    status: compactString(source?.status)
  };
}

function entityValueFromInput(input: string | NormalizedSignalEntity): string | null {
  if (typeof input === "string") {
    return compactString(input);
  }

  return compactString(input.value) || compactString(input.name) || compactString(input.id);
}

function watchlistNameFromInput(input: string | NormalizedSignalWatchlist): string | null {
  if (typeof input === "string") {
    return compactString(input);
  }

  return compactString(input.name) || compactString(input.id);
}

function addUnique<T extends { id: string }>(map: Map<string, T>, fact: T | null): void {
  if (fact) {
    map.set(fact.id, fact);
  }
}

function addEntity(map: Map<string, EntityFact>, rawValue: unknown): void {
  addUnique(map, entityFromValue(rawValue));
}

function addExactEntitiesFromText(map: Map<string, EntityFact>, text: unknown): void {
  const value = compactString(text);
  if (!value) {
    return;
  }

  for (const match of value.matchAll(cveRegex)) {
    addEntity(map, match[0]);
  }

  for (const match of value.matchAll(ipv4CandidateRegex)) {
    if (isValidIpv4(match[0])) {
      addEntity(map, match[0]);
    }
  }

  for (const match of value.matchAll(domainCandidateRegex)) {
    addEntity(map, match[0]);
  }
}

function signalId(signal: NormalizedSignalV1): string | null {
  return compactString(signal.id) || compactString(signal.signal_id);
}

function signalFact(signal: NormalizedSignalV1, id: string): SignalFact {
  const category = compactString(signal.category);
  const region = compactString(signal.region);

  return {
    id,
    title: compactString(signal.title),
    category,
    severity: typeof signal.severity === "string" || typeof signal.severity === "number" ? signal.severity : null,
    confidence:
      typeof signal.confidence === "string" || typeof signal.confidence === "number"
        ? signal.confidence
        : null,
    observed_at: compactString(signal.observed_at),
    last_seen_at: compactString(signal.last_seen_at),
    region,
    plottable: Boolean(signal.plottable)
  };
}

export function extractGraphFacts(signals: NormalizedSignalV1[]): GraphFacts {
  const signalFacts = new Map<string, SignalFact>();
  const sources = new Map<string, SourceFact>();
  const entities = new Map<string, EntityFact>();
  const regions = new Map<string, NamedFact>();
  const categories = new Map<string, NamedFact>();
  const watchlists = new Map<string, NamedFact>();

  const signalSources = new Map<string, { signalId: string; sourceId: string }>();
  const signalEntities = new Map<string, { signalId: string; entityId: string }>();
  const signalRegions = new Map<string, { signalId: string; regionId: string }>();
  const signalCategories = new Map<string, { signalId: string; categoryId: string }>();
  const signalWatchlists = new Map<string, { signalId: string; watchlistId: string }>();

  for (const signal of signals) {
    const id = signalId(signal);
    if (!id) {
      continue;
    }

    signalFacts.set(id, signalFact(signal, id));

    const source = sourceFact(signal);
    if (source) {
      sources.set(source.id, source);
      signalSources.set(`${id}:${source.id}`, { signalId: id, sourceId: source.id });
    }

    const region = namedFact("region", signal.region);
    if (region) {
      regions.set(region.id, region);
      signalRegions.set(`${id}:${region.id}`, { signalId: id, regionId: region.id });
    }

    const category = namedFact("category", signal.category);
    if (category) {
      categories.set(category.id, category);
      signalCategories.set(`${id}:${category.id}`, { signalId: id, categoryId: category.id });
    }

    const localEntities = new Map<string, EntityFact>();
    for (const entity of signal.entities ?? []) {
      addEntity(localEntities, entityValueFromInput(entity));
    }

    for (const tag of signal.tags ?? []) {
      addEntity(localEntities, tag);
    }

    addExactEntitiesFromText(localEntities, signal.title);
    addExactEntitiesFromText(localEntities, signal.summary);

    for (const entity of localEntities.values()) {
      entities.set(entity.id, entity);
      signalEntities.set(`${id}:${entity.id}`, { signalId: id, entityId: entity.id });
    }

    const explicitWatchlists = [
      ...(signal.watchlists ?? []).map(watchlistNameFromInput),
      ...(signal.watchlist_ids ?? []).map(compactString)
    ];
    for (const watchlistName of explicitWatchlists) {
      const watchlist = namedFact("watchlist", watchlistName);
      if (!watchlist) {
        continue;
      }

      watchlists.set(watchlist.id, watchlist);
      signalWatchlists.set(`${id}:${watchlist.id}`, { signalId: id, watchlistId: watchlist.id });
    }
  }

  return {
    signals: [...signalFacts.values()],
    sources: [...sources.values()],
    entities: [...entities.values()],
    regions: [...regions.values()],
    categories: [...categories.values()],
    watchlists: [...watchlists.values()],
    signalSources: [...signalSources.values()],
    signalEntities: [...signalEntities.values()],
    signalRegions: [...signalRegions.values()],
    signalCategories: [...signalCategories.values()],
    signalWatchlists: [...signalWatchlists.values()]
  };
}
