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
import crypto from 'node:crypto';
const WS_MAGIC = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const MAX_MESSAGE = 1024 * 1024; // 1 MB
const MAX_FRAGMENT_BUF = 2 * 1024 * 1024;
const MAX_BUFFERED_OUT = 1024 * 1024; // per-connection outbound cap (slow-reader eviction)
export const OP_CONT = 0x0;
export const OP_TEXT = 0x1;
export const OP_BINARY = 0x2;
export const OP_CLOSE = 0x8;
export const OP_PING = 0x9;
export const OP_PONG = 0xa;
export function acceptUpgrade(req, socket, handlers) {
    const key = req.headers['sec-websocket-key'];
    const upgrade = req.headers.upgrade?.toLowerCase();
    if (upgrade !== 'websocket' || typeof key !== 'string' || key.length < 16)
        return false;
    const count = wsCount();
    if (handlers.maxConnections && count >= handlers.maxConnections) {
        socket.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
        socket.destroy();
        return true;
    }
    const accept = crypto.createHash('sha1').update(key + WS_MAGIC).digest('base64');
    socket.write('HTTP/1.1 101 Switching Protocols\r\n' +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n` +
        '\r\n');
    socket.setNoDelay?.(true);
    const conn = new WsConn(socket, handlers);
    handlers.onOpen?.(conn, req);
    return true;
}
let liveConnections = 0;
function wsCount() {
    return liveConnections;
}
class WsConn {
    socket;
    handlers;
    frag = null;
    fragOp = 0;
    open = true;
    id;
    constructor(socket, handlers) {
        this.socket = socket;
        this.handlers = handlers;
        this.id = 'ws' + (++WsConn.seq).toString(36);
        liveConnections++;
        socket.on('data', (chunk) => this.onData(chunk));
        socket.on('error', () => this.destroy(1006));
        socket.on('close', () => this.destroy(1001));
        socket.on('end', () => this.destroy(1001));
        socket.setNoDelay?.(true);
    }
    static seq = 0;
    buf = Buffer.alloc(0);
    onData(chunk) {
        this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : Buffer.from(chunk);
        if (this.buf.length > MAX_FRAGMENT_BUF) {
            this.destroy(1009);
            return;
        }
        for (;;) {
            const frame = this.readFrame();
            if (!frame)
                break;
            const { fin, op, payload } = frame;
            switch (op) {
                case OP_TEXT:
                case OP_BINARY:
                    if (fin) {
                        this.emit(op, payload);
                    }
                    else {
                        this.fragOp = op;
                        this.frag = payload;
                    }
                    break;
                case OP_CONT:
                    if (this.frag === null) {
                        this.destroy(1002);
                        return;
                    }
                    this.frag = Buffer.concat([this.frag, payload]);
                    if (this.frag.length > MAX_MESSAGE) {
                        this.destroy(1009);
                        return;
                    }
                    if (fin) {
                        const data = this.frag;
                        const op0 = this.fragOp;
                        this.frag = null;
                        this.fragOp = 0;
                        this.emit(op0, data);
                    }
                    break;
                case OP_PING:
                    this.sendFrame(OP_PONG, payload);
                    break;
                case OP_PONG:
                    break;
                case OP_CLOSE: {
                    const code = payload.length >= 2 ? payload.readUInt16BE(0) : 1000;
                    this.sendFrame(OP_CLOSE, payload.subarray(0, Math.min(125, payload.length)));
                    this.destroy(code);
                    return;
                }
                default:
                    this.destroy(1002);
                    return;
            }
        }
    }
    emit(op, payload) {
        if (payload.length > MAX_MESSAGE) {
            this.destroy(1009);
            return;
        }
        this.handlers.onMessage?.(this, payload, op === OP_TEXT);
    }
    readFrame() {
        const buf = this.buf;
        if (buf.length < 2)
            return null;
        const b0 = buf[0];
        const b1 = buf[1];
        const fin = (b0 & 0x80) !== 0;
        const op = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let len = b1 & 0x7f;
        let offset = 2;
        if (len === 126) {
            if (buf.length < 4)
                return null;
            len = buf.readUInt16BE(2);
            offset = 4;
        }
        else if (len === 127) {
            if (buf.length < 10)
                return null;
            const big = buf.readBigUInt64BE(2);
            if (big > BigInt(MAX_MESSAGE)) {
                this.destroy(1009);
                return null;
            }
            len = Number(big);
            offset = 10;
        }
        if (len > MAX_MESSAGE) {
            this.destroy(1009);
            return null;
        }
        let mask = null;
        if (masked) {
            if (buf.length < offset + 4)
                return null;
            mask = buf.subarray(offset, offset + 4);
            offset += 4;
        }
        else {
            // client frames MUST be masked (RFC 6455 §5.1)
            this.destroy(1002);
            return null;
        }
        if (buf.length < offset + len)
            return null;
        const payload = Buffer.from(buf.subarray(offset, offset + len));
        if (mask) {
            for (let i = 0; i < payload.length; i++)
                payload[i] ^= mask[i % 4];
        }
        // copy the remainder so the big parent chunk is not retained by subarray (SPEC §6)
        this.buf = buf.length > offset + len ? Buffer.from(buf.subarray(offset + len)) : Buffer.alloc(0);
        return { fin, op, payload };
    }
    sendFrame(op, payload) {
        if (!this.open)
            return false;
        // backpressure discipline (SPEC §6): a slow reader never owns unbounded memory
        const buffered = this.socket.writableLength ?? 0;
        if (buffered > MAX_BUFFERED_OUT) {
            this.destroy(1008);
            return false;
        }
        const len = payload.length;
        let header;
        if (len < 126) {
            header = Buffer.from([0x80 | op, len]);
        }
        else if (len < 65536) {
            header = Buffer.alloc(4);
            header[0] = 0x80 | op;
            header[1] = 126;
            header.writeUInt16BE(len, 2);
        }
        else {
            header = Buffer.alloc(10);
            header[0] = 0x80 | op;
            header[1] = 127;
            header.writeBigUInt64BE(BigInt(len), 2);
        }
        try {
            this.socket.write(Buffer.concat([header, payload]));
            return true;
        }
        catch {
            this.destroy(1006);
            return false;
        }
    }
    sendText(text) { return this.sendFrame(OP_TEXT, Buffer.from(text, 'utf8')); }
    sendBinary(data) { return this.sendFrame(OP_BINARY, Buffer.from(data)); }
    ping() { return this.sendFrame(OP_PING, Buffer.alloc(0)); }
    close(code = 1000, reason = '') {
        const body = Buffer.alloc(2 + Math.min(123, reason.length));
        body.writeUInt16BE(code, 0);
        if (reason)
            body.write(reason.slice(0, 123), 2);
        this.sendFrame(OP_CLOSE, body);
        this.destroy(code);
    }
    destroy(code) {
        if (!this.open)
            return;
        this.open = false;
        liveConnections = Math.max(0, liveConnections - 1);
        try {
            this.socket.destroy();
        }
        catch { /* ignore */ }
        this.handlers.onClose?.(this, code);
    }
}
//# sourceMappingURL=ws.js.map