/**
 * birrstack-server — metrics (obs/metrics).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Prometheus text exposition (v0.0.4). Memory discipline (SPEC §6):
 * - label cardinality caps: routes are collapsed to their pattern (never raw URLs),
 *   identities are NEVER labels, per-metric series budget (default 200) with
 *   least-recently-created eviction.
 * - Histograms use fixed buckets; sums/counts only — no per-observation storage.
 */

export interface Counter { help: string; }
interface SeriesVal { value: number; seen: number; }

const DEFAULT_MAX_SERIES = 200;

export class Metrics {
  private counters = new Map<string, Map<string, SeriesVal>>();
  private gauges = new Map<string, number>();
  private counterMeta = new Map<string, string>();
  private histogramMeta = new Map<string, { help: string; buckets: number[] }>();
  private histograms = new Map<string, Map<string, { buckets: number[]; count: number; sum: number; seen: number }>>();
  private maxSeries: number;
  private created = 0;

  constructor(maxSeries = DEFAULT_MAX_SERIES) {
    this.maxSeries = maxSeries;
  }

  private evictIfNeeded(map: Map<string, { seen: number }>): void {
    if (map.size <= this.maxSeries) return;
    // evict oldest-seen entries until under budget (no unbounded cardinality)
    const entries = [...map.entries()].sort((a, b) => a[1].seen - b[1].seen);
    const drop = map.size - this.maxSeries;
    for (let i = 0; i < drop; i++) map.delete(entries[i]![0]);
  }

  incCounter(name: string, labels: Record<string, string> = {}, value = 1, help = ''): void {
    let series = this.counters.get(name);
    if (!series) { series = new Map(); this.counters.set(name, series); }
    if (help && !this.counterMeta.has(name)) this.counterMeta.set(name, help);
    const key = this.encodeLabels(labels);
    const cur = series.get(key) ?? { value: 0, seen: ++this.created };
    cur.value += value;
    cur.seen = ++this.created;
    series.set(key, cur);
    this.evictIfNeeded(series);
  }

  setGauge(name: string, value: number, help = ''): void {
    if (help && !this.counterMeta.has(name)) this.counterMeta.set(name, help);
    this.gauges.set(name, value);
  }

  observe(name: string, labels: Record<string, string>, value: number, buckets: number[] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000], help = ''): void {
    let meta = this.histogramMeta.get(name);
    if (!meta) { meta = { help, buckets }; this.histogramMeta.set(name, meta); }
    let series = this.histograms.get(name);
    if (!series) { series = new Map(); this.histograms.set(name, series); }
    const key = this.encodeLabels(labels);
    const cur = series.get(key) ?? { buckets: new Array(meta.buckets.length + 1).fill(0), count: 0, sum: 0, seen: ++this.created };
    let placed = false;
    for (let i = 0; i < meta.buckets.length; i++) {
      if (value <= meta.buckets[i]!) { cur.buckets[i] = (cur.buckets[i] ?? 0) + 1; placed = true; }
    }
    if (!placed) cur.buckets[meta.buckets.length] = (cur.buckets[meta.buckets.length] ?? 0) + 1;
    cur.count += 1;
    cur.sum += value;
    cur.seen = ++this.created;
    series.set(key, cur);
    this.evictIfNeeded(series);
  }

  private encodeLabels(labels: Record<string, string>): string {
    const keys = Object.keys(labels).sort();
    if (!keys.length) return '';
    return keys.map((k) => `${k}="${String(labels[k]).replace(/"/g, "'")}"`).join(',');
  }

  /** Prometheus text format. */
  render(): string {
    const out: string[] = [];
    for (const [name, series] of this.counters) {
      out.push(`# TYPE ${name} counter`);
      const help = this.counterMeta.get(name);
      if (help) out.push(`# HELP ${name} ${help}`);
      if (!series.size) out.push(`${name} 0`);
      for (const [key, val] of series) out.push(`${name}${key ? '{' + key + '}' : ''} ${val.value}`);
    }
    for (const [name, value] of this.gauges) {
      out.push(`# TYPE ${name} gauge`);
      const help = this.counterMeta.get(name);
      if (help) out.push(`# HELP ${name} ${help}`);
      out.push(`${name} ${value}`);
    }
    for (const [name, meta] of this.histogramMeta) {
      const series = this.histograms.get(name) ?? new Map();
      out.push(`# TYPE ${name} histogram`);
      if (meta.help) out.push(`# HELP ${name} ${meta.help}`);
      for (const [key, val] of series) {
        // Prometheus histograms are cumulative: le=N includes all values <= N
        let cumulative = 0;
        for (let i = 0; i < meta.buckets.length; i++) {
          cumulative += val.buckets[i] ?? 0;
          out.push(`${name}_bucket${key ? '{' + key + ',' : '{'}le="${meta.buckets[i]}"} ${cumulative}`);
        }
        out.push(`${name}_bucket${key ? '{' + key + ',' : '{'}le="+Inf"} ${val.count}`);
        out.push(`${name}_sum${key ? '{' + key + '}' : ''} ${val.sum}`);
        out.push(`${name}_count${key ? '{' + key + '}' : ''} ${val.count}`);
      }
    }
    return out.join('\n') + '\n';
  }

  /** Wipe all series (used in tests and on shutdown). */
  reset(): void {
    this.counters.clear(); this.gauges.clear(); this.histograms.clear();
    this.histogramMeta.clear(); this.counterMeta.clear(); this.created = 0;
  }
}
