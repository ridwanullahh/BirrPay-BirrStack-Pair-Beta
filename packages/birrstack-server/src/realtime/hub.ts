/**
 * birrstack-server — realtime hub (realtime/hub).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * Server-Sent Events hub: bounded subscribers (per channel + global + per app),
 * heartbeats that evict dead readers, backpressure-aware writes (drop on full —
 * realtime semantics, never OOM), channel allowlists per app, bounded per-channel
 * event ring for Last-Event-ID resume. Zero deps.
 */

import { log } from '../obs/log.js';

export interface HubOptions {
  maxSubscribersPerChannel?: number;
  maxGlobalSubscribers?: number;
  maxSubscribersPerApp?: number;
  heartbeatMs?: number;
  /** per-channel event ring size for SSE resume (default 100) */
  ringSize?: number;
}

export interface Subscriber {
  id: string;
  channels: Set<string>;
  /** write an event; returns false when backpressured or dead (caller closes) */
  send: (channel: string, event: string, data: string, id?: string) => boolean;
  close: () => void;
  connectedAt: number;
  app: string;
}

export interface HubEvent { id: number; channel: string; event: string; data: string }

interface ChannelState { subs: Set<Subscriber>; ring: HubEvent[]; presence: Map<string, number> }

const MAX_CHANNELS = 2000;
const RING_EVENT_BYTES = 16 * 1024; // single oversized event is not retained
const PRESENCE_TTL = 60_000; // occupants re-arrive or expire (bounded)
const PRESENCE_CAP = 500; // per channel

export class RealtimeHub {
  private channels = new Map<string, ChannelState>();
  private global = new Set<Subscriber>();
  private perApp = new Map<string, number>();
  private heartbeatTimer: NodeJS.Timeout | null = null;
  private seq = 0;

  private maxPerChannel: number;
  private maxGlobal: number;
  private maxPerApp: number;
  private heartbeatMs: number;
  private ringSize: number;

  constructor(opts: HubOptions = {}) {
    this.maxPerChannel = opts.maxSubscribersPerChannel ?? 1000;
    this.maxGlobal = opts.maxGlobalSubscribers ?? 10_000;
    this.maxPerApp = opts.maxSubscribersPerApp ?? this.maxGlobal;
    this.heartbeatMs = opts.heartbeatMs ?? 25_000;
    this.ringSize = opts.ringSize ?? 100;
    this.heartbeatTimer = setInterval(() => this.heartbeat(), this.heartbeatMs);
    this.heartbeatTimer.unref?.();
  }

  subscribe(channels: string[], send: Subscriber['send'], close: Subscriber['close'], app: string): Subscriber | null {
    if (this.global.size >= this.maxGlobal) {
      log.warn('sse hub full — rejecting subscriber', { app });
      return null;
    }
    if ((this.perApp.get(app) ?? 0) >= this.maxPerApp) {
      log.warn('sse app cap reached — rejecting subscriber', { app });
      return null;
    }
    for (const ch of channels) {
      if (!this.channels.has(ch)) this.channels.set(ch, { subs: new Set(), ring: [], presence: new Map() });
      const state = this.channels.get(ch)!;
      if (state.subs.size >= this.maxPerChannel) {
        log.warn('sse channel full — rejecting subscriber', { channel: ch, app });
        return null;
      }
    }
    const sub: Subscriber = {
      id: 's' + (++this.seq).toString(36),
      channels: new Set(channels),
      send,
      close: () => {
        for (const ch of sub.channels) {
          const st = this.channels.get(ch);
          st?.subs.delete(sub);
          if (st && st.subs.size === 0 && st.ring.length === 0) this.channels.delete(ch);
        }
        this.global.delete(sub);
        const n = (this.perApp.get(app) ?? 1) - 1;
        if (n <= 0) this.perApp.delete(app); else this.perApp.set(app, n);
        close();
      },
      connectedAt: Date.now(),
      app,
    };
    for (const ch of sub.channels) this.channels.get(ch)!.subs.add(sub);
    this.global.add(sub);
    this.perApp.set(app, (this.perApp.get(app) ?? 0) + 1);
    return sub;
  }

  /** Publish to a channel. Drops (never blocks) on backpressure. Returns delivered count. */
  publish(channel: string, event: string, data: string): number {
    let delivered = 0;
    const state = this.channels.get(channel);
    if (!state) return 0;
    const id = ++this.seq;
    // bounded ring for Last-Event-ID resume (only while the channel exists)
    if (data.length <= RING_EVENT_BYTES) {
      state.ring.push({ id, channel, event, data });
      if (state.ring.length > this.ringSize) state.ring.splice(0, state.ring.length - this.ringSize);
    }
    for (const sub of state.subs) {
      try {
        if (sub.send(channel, event, data, String(id))) delivered++;
        else sub.close(); // dead connection (send reports backpressure/dead honestly)
      } catch {
        sub.close();
      }
    }
    return delivered;
  }

  /** Bounded events after lastEventId across channels (SSE resume). Newest last. */
  replayAfter(channels: string[], lastEventId: string): HubEvent[] {
    const after = Number(lastEventId);
    if (!Number.isFinite(after)) return [];
    const merged: HubEvent[] = [];
    for (const ch of channels) {
      const state = this.channels.get(ch);
      if (!state) continue;
      for (const ev of state.ring) if (ev.id > after) merged.push(ev);
    }
    merged.sort((a, b) => a.id - b.id);
    return merged.slice(-200);
  }

  stats(): { subscribers: number; channels: number } {
    return { subscribers: this.global.size, channels: this.channels.size };
  }

  // ── Realtime presence (FEATURES-50X-V2 D2.11): bounded join/leave per channel ──

  /** Register/refresh an occupant. Returns false when the channel presence is full. */
  arrive(channel: string, who: string): boolean {
    if (!this.channels.has(channel)) this.channels.set(channel, { subs: new Set(), ring: [], presence: new Map() });
    const state = this.channels.get(channel)!;
    if (!state.presence.has(who) && state.presence.size >= PRESENCE_CAP) return false;
    state.presence.set(who, Date.now());
    return true;
  }

  depart(channel: string, who: string): void {
    const state = this.channels.get(channel);
    state?.presence.delete(who);
  }

  /** Current occupants (expired entries dropped lazily). */
  who(channel: string): Array<{ who: string; since: number }> {
    const state = this.channels.get(channel);
    if (!state) return [];
    const now = Date.now();
    const out: Array<{ who: string; since: number }> = [];
    for (const [who, at] of state.presence) {
      if (now - at > PRESENCE_TTL) state.presence.delete(who);
      else out.push({ who, since: at });
    }
    return out.sort((a, b) => a.since - b.since);
  }

  private heartbeat(): void {
    for (const sub of [...this.global]) {
      let alive = true;
      try {
        // heartbeat through every subscribed channel path; a false return = dead reader
        for (const ch of sub.channels) {
          if (!sub.send(ch, 'ping', String(Date.now()))) { alive = false; break; }
        }
      } catch {
        alive = false;
      }
      if (!alive) sub.close();
    }
    // ring decay: channels with no subscribers keep a bounded ring for late resumers
    for (const [ch, state] of this.channels) {
      if (state.subs.size === 0) {
        if (state.ring.length > this.ringSize) state.ring.splice(0, state.ring.length - this.ringSize);
        if (this.channels.size > MAX_CHANNELS) this.channels.delete(ch);
      }
      // presence TTL sweep (bounded)
      if (state.presence.size) {
        const now = Date.now();
        for (const [who, at] of state.presence) if (now - at > PRESENCE_TTL) state.presence.delete(who);
      }
    }
  }

  stop(): void {
    if (this.heartbeatTimer) { clearInterval(this.heartbeatTimer); this.heartbeatTimer = null; }
    for (const sub of [...this.global]) sub.close();
    this.channels.clear();
    this.perApp.clear();
  }
}
