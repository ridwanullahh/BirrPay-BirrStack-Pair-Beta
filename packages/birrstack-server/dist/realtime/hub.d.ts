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
export interface HubEvent {
    id: number;
    channel: string;
    event: string;
    data: string;
}
export declare class RealtimeHub {
    private channels;
    private global;
    private perApp;
    private heartbeatTimer;
    private seq;
    private maxPerChannel;
    private maxGlobal;
    private maxPerApp;
    private heartbeatMs;
    private ringSize;
    constructor(opts?: HubOptions);
    subscribe(channels: string[], send: Subscriber['send'], close: Subscriber['close'], app: string): Subscriber | null;
    /** Publish to a channel. Drops (never blocks) on backpressure. Returns delivered count. */
    publish(channel: string, event: string, data: string): number;
    /** Bounded events after lastEventId across channels (SSE resume). Newest last. */
    replayAfter(channels: string[], lastEventId: string): HubEvent[];
    stats(): {
        subscribers: number;
        channels: number;
    };
    /** Register/refresh an occupant. Returns false when the channel presence is full. */
    arrive(channel: string, who: string): boolean;
    depart(channel: string, who: string): void;
    /** Current occupants (expired entries dropped lazily). */
    who(channel: string): Array<{
        who: string;
        since: number;
    }>;
    private heartbeat;
    stop(): void;
}
//# sourceMappingURL=hub.d.ts.map