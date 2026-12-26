// =============================================================================
// UNDOCY STUDIO — Zero-Dependency In-Memory O(1) LRU Cache (native ES Map)
// Guarantees instant repo switching & day drill-down without unbounded RAM.
// =============================================================================

export interface UiLruStats {
  entries: number;
  maxEntries: number;
  hits: number;
  misses: number;
  evictions: number;
  hitRatePct: number;
}

interface CacheSlot<V> {
  value: V;
  storedAtMs: number;
}

export class UiLruCache<V> {
  private readonly map = new Map<string, CacheSlot<V>>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;
  private hits = 0;
  private misses = 0;
  private evictions = 0;

  constructor(maxEntries: number, ttlMs = 0) {
    this.maxEntries = Math.max(1, maxEntries);
    this.ttlMs = Math.max(0, ttlMs);
  }

  get(key: string): { value: V; stale: boolean } | null {
    const slot = this.map.get(key);
    if (!slot) {
      this.misses++;
      return null;
    }
    this.hits++;
    // Promote to MRU by moving key to the end of Map insertion order.
    this.map.delete(key);
    this.map.set(key, slot);
    const stale = this.ttlMs > 0 && Date.now() - slot.storedAtMs > this.ttlMs;
    return { value: slot.value, stale };
  }

  set(key: string, value: V): void {
    if (this.map.has(key)) {
      this.map.delete(key);
    }
    this.map.set(key, { value, storedAtMs: Date.now() });
    while (this.map.size > this.maxEntries) {
      const oldestKey = this.map.keys().next().value;
      if (oldestKey === undefined) break;
      this.map.delete(oldestKey);
      this.evictions++;
    }
  }

  deletePrefix(prefix: string): number {
    let removed = 0;
    for (const k of Array.from(this.map.keys())) {
      if (k === prefix || k.startsWith(prefix)) {
        this.map.delete(k);
        removed++;
      }
    }
    return removed;
  }

  clear(): number {
    const n = this.map.size;
    this.map.clear();
    return n;
  }

  stats(): UiLruStats {
    const total = this.hits + this.misses;
    return {
      entries: this.map.size,
      maxEntries: this.maxEntries,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      hitRatePct: total === 0 ? 0 : Math.min(100, Math.floor((this.hits * 100) / total)),
    };
  }
}
