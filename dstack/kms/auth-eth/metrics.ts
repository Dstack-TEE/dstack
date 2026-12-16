// SPDX-FileCopyrightText: © 2025 Phala Network <dstack@phala.network>
//
// SPDX-License-Identifier: Apache-2.0

const RPC_LATENCY_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30];

function escapeLabel(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');
}

function labels(pairs: Record<string, string>): string {
  const entries = Object.entries(pairs);
  if (entries.length === 0) return '';
  return `{${entries.map(([k, v]) => `${k}="${escapeLabel(v)}"`).join(',')}}`;
}

class Counter {
  private counts = new Map<string, number>();

  inc(key: string, by = 1) {
    this.counts.set(key, (this.counts.get(key) ?? 0) + by);
  }

  render(name: string, help: string, labelNames: string[]): string {
    let out = `# HELP ${name} ${help}\n# TYPE ${name} counter\n`;
    if (this.counts.size === 0) {
      out += `${name} 0\n`;
      return out;
    }
    for (const [key, value] of [...this.counts.entries()].sort()) {
      const values = key.split('\t');
      const pair: Record<string, string> = {};
      labelNames.forEach((name, i) => {
        pair[name] = values[i] ?? '';
      });
      out += `${name}${labels(pair)} ${value}\n`;
    }
    return out;
  }

  reset() {
    this.counts.clear();
  }
}

class Histogram {
  private readonly series = new Map<string, { counts: number[]; sum: number; count: number }>();

  constructor(private readonly buckets: number[]) {}

  observe(key: string, seconds: number) {
    let series = this.series.get(key);
    if (!series) {
      series = { counts: this.buckets.map(() => 0), sum: 0, count: 0 };
      this.series.set(key, series);
    }
    for (let i = 0; i < this.buckets.length; i++) {
      if (seconds <= this.buckets[i]) series.counts[i] += 1;
    }
    series.sum += seconds;
    series.count += 1;
  }

  render(name: string, help: string, labelNames: string[]): string {
    let out = `# HELP ${name} ${help}\n# TYPE ${name} histogram\n`;
    if (this.series.size === 0) return out;
    for (const [key, series] of [...this.series.entries()].sort()) {
      const values = key.split('\t');
      const pair: Record<string, string> = {};
      labelNames.forEach((name, i) => {
        pair[name] = values[i] ?? '';
      });
      this.buckets.forEach((le, i) => {
        out += `${name}_bucket${labels({ ...pair, le: String(le) })} ${series.counts[i]}\n`;
      });
      out += `${name}_bucket${labels({ ...pair, le: '+Inf' })} ${series.count}\n`;
      out += `${name}_sum${labels(pair)} ${series.sum}\n`;
      out += `${name}_count${labels(pair)} ${series.count}\n`;
    }
    return out;
  }

  reset() {
    this.series.clear();
  }
}

const rpcRequests = new Counter();
const rpcLatency = new Histogram(RPC_LATENCY_BUCKETS);
const httpRequests = new Counter();
const cacheLookups = new Counter();

export const metrics = {
  observeRpc(method: string, provider: string, outcome: 'ok' | 'error', seconds: number) {
    rpcRequests.inc(`${method}\t${provider}\t${outcome}`);
    rpcLatency.observe(`${method}\t${provider}`, seconds);
  },

  observeHttp(route: string, status: string) {
    httpRequests.inc(`${route}\t${status}`);
  },

  observeCache(cache: string, result: 'hit' | 'miss') {
    cacheLookups.inc(`${cache}\t${result}`);
  },

  reset() {
    rpcRequests.reset();
    rpcLatency.reset();
    httpRequests.reset();
    cacheLookups.reset();
  },

  render(): string {
    return [
      rpcRequests.render(
        'auth_eth_rpc_requests_total',
        'JSON-RPC requests sent to Ethereum providers.',
        ['method', 'provider', 'outcome'],
      ),
      rpcLatency.render(
        'auth_eth_rpc_request_duration_seconds',
        'JSON-RPC request latency in seconds.',
        ['method', 'provider'],
      ),
      httpRequests.render(
        'auth_eth_http_requests_total',
        'Auth API HTTP requests by route and status.',
        ['route', 'status'],
      ),
      cacheLookups.render(
        'auth_eth_cache_lookups_total',
        'Auth API cache lookups by cache and result.',
        ['cache', 'result'],
      ),
    ].join('');
  },
};
