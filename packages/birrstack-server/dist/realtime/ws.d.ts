/**
 * birrstack-server — from-scratch WebSocket server (realtime/ws).
 *
 * BismiLLAH Ar-Rahman Ar-Raheem. Ash-hadu an laa ilaaha illa-Llah wahdaHu laa sharikalah,
 * wa ash-hadu anna Muhammadan 'Abduhu wa Rasooluh. Laa hawla wa laa quwwata illaa biLLAH.
 *
 * RFC 6455 server: handshake (Sec-WebSocket-Accept), masked client frames,
 * text/binary/ping/pong/close, fragmentation handling, hard message-size cap,
 * bounded frame buffer. Server→client unmasked per spec. Zero deps.
 */
import type net from 'node:net';
import type { IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';
export declare const OP_CONT = 0;
export declare const OP_TEXT = 1;
export declare const OP_BINARY = 2;
export declare const OP_CLOSE = 8;
export declare const OP_PING = 9;
export declare const OP_PONG = 10;
export interface WsConnection {
    id: string;
    sendText(text: string): boolean;
    sendBinary(data: Uint8Array): boolean;
    ping(): boolean;
    close(code?: number, reason?: string): void;
    readonly open: boolean;
}
export interface WsHandlers {
    onOpen?: (conn: WsConnection, req: IncomingMessage) => void;
    onMessage?: (conn: WsConnection, data: Buffer, isText: boolean) => void;
    onClose?: (conn: WsConnection, code: number) => void;
    maxConnections?: number;
}
export declare function acceptUpgrade(req: IncomingMessage, socket: Duplex, handlers: WsHandlers): boolean;
export type WsSocket = net.Socket | Duplex;
//# sourceMappingURL=ws.d.ts.map