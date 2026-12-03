/*
 * d2ktg worker-mode relay — Cloudflare Worker for the d2k Telegram tunnel.
 *
 * Replaces the shared project VPS relay (TG_RELAY_URL=wss://85.192.60.175.nip.io/ws)
 * with a Worker you deploy to your own Cloudflare account. No VPS, no domain,
 * no enrollment service: the router talks MUX (v1, no flow control) over a
 * single WebSocket, and this Worker opens a plain TCP connection to the
 * Telegram datacenter and pipes bytes.
 *
 * Wire format (one WebSocket binary message = one MUX frame, big-endian):
 *   byte 0..1  stream_id (uint16; 0 is reserved for control frames)
 *   byte 2     type
 *   byte 3..   payload
 *
 * Types used here (v1 mode — no MUX_WINDOW, no credit accounting):
 *   1 CONNECT     payload = [kind=1][ipv4 x4][port x2]   (d2ktg sends IPv4 only)
 *   2 DATA        payload = raw bytes
 *   3 CLOSE       payload = empty
 *   4 CONNECT_OK  payload = empty (v1)
 *   5 CONNECT_FAIL payload = empty
 *
 * Cloudflare Workers free tier: outgoing `connect()` is restricted to port 443.
 * Telegram datacenters serve MTProto on 443, so every CONNECT is dialled to the
 * target IP on port 443 regardless of the port carried in the frame.
 *
 * MIT License (this file). Based on the WebSocket/bridge structure of
 * Flowseal/tg-ws-proxy (MIT) via r2o's worker; the MUX framing is from
 * necronicle/d2k (MIT).
 */
import { connect } from "cloudflare:sockets";

const WS_PATH = "/ws";
const TELEGRAM_PORT = 443;

const MUX_CONNECT = 1;
const MUX_DATA = 2;
const MUX_CLOSE = 3;
const MUX_CONNECT_OK = 4;
const MUX_CONNECT_FAIL = 5;

// Same limits as the router (telegram/include/tg_streams.h).
const MAX_STREAMS = 1024;
const CONNECT_TIMEOUT_MS = 5000;
const SOCKET_QUEUE_BYTES = 4 * 1024 * 1024; // per-stream router->telegram budget
const SOCKET_QUEUE_MESSAGES = 512;
const WS_CHUNK_BYTES = 64 * 1024; // telegram->router MUX_DATA chunk

// Telegram IPv4 ranges (AS62014 / AS59930). Keep in sync with
// files/d2k-tg-firewall.sh on the router. Only IPv4 is dialled by d2ktg.
const TELEGRAM_NETWORKS_V4 = [
  ["149.154.160.0", 20],
  ["91.108.4.0", 22],
  ["91.108.8.0", 22],
  ["91.108.12.0", 22],
  ["91.108.16.0", 22],
  ["91.108.20.0", 22],
  ["91.108.56.0", 22],
  ["91.105.192.0", 23],
  ["95.161.64.0", 20],
  ["185.76.151.0", 24],
];

function ipv4ToNumber(ip) {
  return ip.split(".").reduce((n, part) => (n << 8n) | BigInt(Number(part) & 0xff), 0n);
}

// Precomputed [network_number, shift] pairs for fast CIDR membership tests.
const V4_NETWORKS = TELEGRAM_NETWORKS_V4.map(([base, prefix]) => {
  const shift = 32 - prefix;
  return { shift, network: ipv4ToNumber(base) >> BigInt(shift) };
});

function ipv4String(bytes) {
  if (bytes.length !== 4) return null;
  if (bytes.every((b) => b >= 0 && b <= 255) === false) return null;
  return bytes.join(".");
}

function inTelegramNetwork(ip) {
  const address = ipv4ToNumber(ip);
  return V4_NETWORKS.some(({ shift, network }) => (address >> BigInt(shift)) === network);
}

function decodeConnect(payload) {
  // [kind=1][ipv4 x4][port x2] = 7 bytes. d2ktg never sends IPv6 here.
  if (!payload || payload.byteLength !== 7 || payload[0] !== 1) return null;
  const ip = ipv4String([payload[1], payload[2], payload[3], payload[4]]);
  if (!ip) return null;
  const port = (payload[5] << 8) | payload[6];
  if (!port) return null;
  return { ip, port };
}

function encodeFrame(streamId, type, payload) {
  const p = payload || new Uint8Array(0);
  const frame = new Uint8Array(3 + p.byteLength);
  frame[0] = (streamId >> 8) & 0xff;
  frame[1] = streamId & 0xff;
  frame[2] = type;
  frame.set(p, 3);
  return frame;
}

function sendFrame(ws, streamId, type, payload) {
  if (ws.readyState !== 1) return false;
  try {
    ws.send(encodeFrame(streamId, type, payload));
    return true;
  } catch {
    return false;
  }
}

export default {
  async fetch(request, env = {}) {
    const upgrade = request.headers.get("Upgrade")?.toLowerCase();
    if (request.method !== "GET" || upgrade !== "websocket") {
      return new Response("Expected WebSocket", { status: 426 });
    }
    if (new URL(request.url).pathname !== WS_PATH) {
      return new Response("Not found", { status: 404 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    serveMux(server, env);
    return new Response(null, { status: 101, webSocket: client });
  },
};

function serveMux(ws, env) {
  ws.binaryType = "arraybuffer";
  const streams = new Map(); // streamId -> stream state
  const extraTargets = (env.D2K_TG_TARGETS || "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(s));

  function isAllowed(ip) {
    return extraTargets.includes(ip) || inTelegramNetwork(ip);
  }

  function cleanup(streamId) {
    const st = streams.get(streamId);
    if (!st) return;
    streams.delete(streamId);
    if (!st.closed) {
      st.closed = true;
      try {
        st.reader?.cancel().catch(() => {});
        st.reader?.releaseLock();
      } catch {}
      try {
        st.writer?.abort().catch(() => {});
        st.writer?.releaseLock();
      } catch {}
      void st.socket.close().catch(() => {});
    }
  }

  function log(fields) {
    if (env.D2K_TG_LOG_SESSIONS === "1") console.log(fields);
  }

  async function writeToSocket(ws, streamId, st, payload) {
    if (st.closed) return;
    const bytes = payload.slice(); // payload is a fresh view per message anyway
    if (
      st.queue.length >= SOCKET_QUEUE_MESSAGES ||
      st.pendingBytes + bytes.byteLength > SOCKET_QUEUE_BYTES
    ) {
      // Router exceeded the per-stream budget; drop this stream cleanly.
      sendFrame(ws, streamId, MUX_CLOSE);
      cleanup(streamId);
      return;
    }
    st.pendingBytes += bytes.byteLength;
    st.queue.push(bytes);
    if (!st.writing) void pumpWrites(ws, streamId, st);
  }

  async function pumpWrites(ws, streamId, st) {
    st.writing = true;
    try {
      while (!st.closed && st.queue.length) {
        const bytes = st.queue[0];
        await st.writer.write(bytes);
        st.queue.shift();
        st.pendingBytes -= bytes.byteLength;
      }
    } catch {
      if (!st.closed) {
        sendFrame(ws, streamId, MUX_CLOSE);
        cleanup(streamId);
      }
    } finally {
      st.writing = false;
    }
  }

  async function readSocket(ws, streamId, st) {
    let done = false;
    try {
      const reader = st.socket.readable.getReader();
      st.reader = reader;
      while (!st.closed) {
        const read = await reader.read();
        if (read.done) {
          done = true;
          break;
        }
        for (let off = 0; off < read.value.byteLength; off += WS_CHUNK_BYTES) {
          const part = read.value.subarray(off, off + WS_CHUNK_BYTES);
          if (!sendFrame(ws, streamId, MUX_DATA, part)) return;
        }
      }
    } catch {
      // socket read error: treat as EOF
    }
    if (!st.closed) {
      sendFrame(ws, streamId, MUX_CLOSE);
      cleanup(streamId);
      log({ event: "d2k_tg_stream_end", stream: streamId, eof: done });
    }
  }

  async function openConnect(ws, streamId, ip) {
    if (streams.size >= MAX_STREAMS) {
      sendFrame(ws, streamId, MUX_CONNECT_FAIL);
      return;
    }
    const socket = connect({ hostname: ip, port: TELEGRAM_PORT });
    const st = {
      id: streamId,
      socket,
      writer: socket.writable.getWriter(),
      reader: null,
      queue: [],
      pendingBytes: 0,
      writing: false,
      closed: false,
    };
    streams.set(streamId, st);

    let failure = null;
    try {
      await Promise.race([
        socket.opened.then(() => null, () => "open_error"),
        new Promise((resolve) => setTimeout(() => resolve("open_timeout"), CONNECT_TIMEOUT_MS)),
      ]);
    } catch {
      failure = "open_error";
    }

    if (failure) {
      log({ event: "d2k_tg_connect_fail", stream: streamId, ip, reason: failure });
      sendFrame(ws, streamId, MUX_CONNECT_FAIL);
      cleanup(streamId);
      return;
    }
    log({ event: "d2k_tg_connect_ok", stream: streamId, ip });
    sendFrame(ws, streamId, MUX_CONNECT_OK); // empty payload in v1 mode
    void readSocket(ws, streamId, st);
  }

  ws.addEventListener("message", (event) => {
    const data = event.data;
    if (typeof data === "string") return; // binary frames only
    const bytes = new Uint8Array(data);
    if (bytes.byteLength < 3) return;
    const streamId = (bytes[0] << 8) | bytes[1];
    const type = bytes[2];
    const payload = bytes.subarray(3);

    if (type === MUX_CONNECT) {
      if (streamId === 0) return;
      if (streams.has(streamId)) return;
      const target = decodeConnect(payload);
      if (!target || !isAllowed(target.ip)) {
        log({ event: "d2k_tg_connect_reject", stream: streamId, ip: target?.ip || null });
        sendFrame(ws, streamId, MUX_CONNECT_FAIL);
        return;
      }
      void openConnect(ws, streamId, target.ip);
      return;
    }

    const st = streams.get(streamId);
    if (!st) return;
    if (type === MUX_DATA) {
      void writeToSocket(ws, streamId, st, payload);
    } else if (type === MUX_CLOSE) {
      sendFrame(ws, streamId, MUX_CLOSE);
      cleanup(streamId);
    }
  });

  ws.addEventListener("close", () => {
    for (const streamId of [...streams.keys()]) cleanup(streamId);
  });
  ws.addEventListener("error", () => {
    for (const streamId of [...streams.keys()]) cleanup(streamId);
  });
}
