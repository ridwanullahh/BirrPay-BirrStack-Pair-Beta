/**
 * birrstack-server — outgoing signed webhooks (obs/outweb).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * HMAC-SHA256-signed deliveries with bounded retries and a bounded delivery history
 * ring. Zero deps; SSRF-guarded via safeFetch. Memory: subscriptions capped, history
 * capped — drop-oldest everywhere.
 */
import type { Logger } from './log.js';
export interface WebhookSubscription {
    id: string;
    app: string;
    url: string;
    /** signing secret (rotatable) */
    secret: string;
    /** events this subscription wants (e.g. ['research.done','draft.done'] or ['*']) */
    events: string[];
    active: boolean;
    createdAt: number;
}
export interface WebhookDelivery {
    id: string;
    subscriptionId: string;
    app: string;
    event: string;
    ok: boolean;
    status?: number;
    attempts: number;
    at: number;
    error?: string;
}
export declare class OutgoingWebhooks {
    private log;
    private subs;
    private history;
    private seq;
    constructor(log: Logger);
    register(sub: Omit<WebhookSubscription, 'id' | 'createdAt' | 'active'> & {
        id?: string;
        active?: boolean;
    }): WebhookSubscription;
    remove(id: string, app: string): boolean;
    rotateSecret(id: string, app: string): WebhookSubscription | null;
    list(app: string): Array<Omit<WebhookSubscription, 'secret'>>;
    /** Deliver an event to every matching active subscription. Never throws. */
    deliver(app: string, event: string, payload: unknown): number;
    private deliverOne;
    private remember;
    recent(app: string, limit?: number): WebhookDelivery[];
    stats(): {
        subscriptions: number;
        history: number;
    };
}
//# sourceMappingURL=outweb.d.ts.map