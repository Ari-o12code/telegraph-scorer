// Public address of the scorer. The machine that runs the model opens a
// WebSocket to /connect, and scoring requests are passed down that connection,
// so the machine itself accepts nothing from the internet.
import { DurableObject } from "cloudflare:workers";
import registerPage from "./register.html";

const MAX_BODY = 1 << 20;
const MAX_REPLY = 64 << 10;
const MAX_JOBS = 4;
const SECOND = 1000;

const PAGE_HEADERS = {
  "Content-Type": "text/html; charset=utf-8",
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
};

const reply = (status, error) =>
  Response.json({ error }, {
    status,
    headers: { "Cache-Control": "no-store", ...(status === 429 || status === 503 ? { "Retry-After": "60" } : {}) },
  });

export class Link extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.jobs = new Map();
    this.times = { beat: 60, every: 10, away: 90, limit: 26 * 60, stale: 60, ...JSON.parse(env.TIMES ?? "{}") };
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  // The open connection, if it has sent a ping lately.
  live() {
    const now = Date.now();
    return this.ctx.getWebSockets().find((ws) => {
      if (ws.readyState !== WebSocket.OPEN) return false;
      const seen = this.ctx.getWebSocketAutoResponseTimestamp(ws)?.getTime() ?? 0;
      return now - Math.max(seen, ws.deserializeAttachment().since) < this.times.stale * SECOND;
    });
  }

  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (pathname === "/connect") return this.connect(request);
    if (pathname === "/health") {
      const ws = this.live();
      return Response.json({ ok: Boolean(ws), adapter_hash: ws?.deserializeAttachment().adapter }, { headers: { "Cache-Control": "no-store" } });
    }
    return this.run(await request.text());
  }

  connect(request) {
    const [client, server] = Object.values(new WebSocketPair());
    for (const old of this.ctx.getWebSockets()) old.close(1012, "replaced");
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({ since: Date.now(), adapter: request.headers.get("X-Adapter-Hash") ?? "" });
    for (const [id, job] of this.jobs) server.send(`${id}\n${job.body}`);
    return new Response(null, { status: 101, webSocket: client });
  }

  webSocketMessage(ws, message) {
    const text = typeof message === "string" ? message : "";
    const cut = text.indexOf("\n");
    const [id, status] = text.slice(0, cut).split(" ");
    if (cut > 0 && text.length <= MAX_REPLY) this.jobs.get(id)?.finish({ status: Number(status), body: text.slice(cut + 1) });
  }

  webSocketClose(ws) {
    ws.close();
  }

  async run(body) {
    if (this.jobs.size >= MAX_JOBS) return reply(503, "busy, try again");
    const id = crypto.randomUUID();
    const { promise, resolve: finish } = Promise.withResolvers();
    this.jobs.set(id, { body, finish });
    const start = Date.now();
    let seen = start;
    const watch = setInterval(() => {
      const now = Date.now();
      if (this.live()) seen = now;
      if (now - seen > this.times.away * SECOND || now - start > this.times.limit * SECOND) finish(null);
    }, SECOND);
    promise.finally(() => {
      clearInterval(watch);
      this.jobs.delete(id);
    });
    this.live()?.send(`${id}\n${body}`);

    const headers = { "Content-Type": "application/json", "Cache-Control": "no-store" };
    const slow = Symbol();
    let timer;
    const first = await Promise.race([promise, new Promise((r) => (timer = setTimeout(r, this.times.beat * SECOND, slow)))]);
    clearTimeout(timer);
    if (first === null) return reply(503, "scorer not reachable, try again");
    if (first !== slow) return new Response(first.body, { status: first.status, headers });
    if (!this.live()) {
      const late = await promise;
      return late ? new Response(late.body, { status: late.status, headers }) : reply(503, "scorer not reachable, try again");
    }

    // A long batch keeps the connection open with spaces, which are valid before
    // JSON. A batch that fails after that breaks the connection, because a 200
    // without results would be read as a refusal.
    const space = new TextEncoder().encode(" ");
    let beat;
    return new Response(new ReadableStream({
      start: (out) => {
        out.enqueue(space);
        beat = setInterval(() => out.enqueue(space), this.times.every * SECOND);
        promise.then((done) => {
          clearInterval(beat);
          if (done?.status !== 200) return out.error(new Error("batch failed"));
          out.enqueue(new TextEncoder().encode(done.body));
          out.close();
        });
      },
      cancel: () => {
        clearInterval(beat);
        finish(null);
      },
    }), { headers });
  }
}

async function sameKey(given, wanted) {
  if (!wanted || wanted.length < 32) return false;
  const digest = (s) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return crypto.subtle.timingSafeEqual(await digest(given), await digest(wanted));
}

async function readBody(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request.body ?? []) {
    size += chunk.byteLength;
    if (size > MAX_BODY) return null;
    chunks.push(chunk);
  }
  return new Blob(chunks).text();
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    const route = `${request.method} ${pathname}`;
    const caller = request.headers.get("CF-Connecting-IP") ?? "";
    const link = env.LINK.get(env.LINK.idFromName("scorer"));

    if (route === "GET /connect") {
      if (!(await env.CONNECT_LIMIT.limit({ key: caller })).success) return reply(429, "too many requests");
      const given = (request.headers.get("Authorization") ?? "").replace(/^Bearer /, "");
      if (!(await sameKey(given, env.KEY))) return reply(401, "wrong key");
      if (request.headers.get("Upgrade") !== "websocket") return reply(426, "WebSocket only");
      return link.fetch(request);
    }
    if (route === "GET /register") return new Response(registerPage, { headers: PAGE_HEADERS });
    if (route !== "POST /runnable" && route !== "GET /health") return reply(404, "not found");
    if (!(await env.CALLER_LIMIT.limit({ key: caller })).success || !(await env.TOTAL_LIMIT.limit({ key: "all" })).success) {
      return reply(429, "too many requests");
    }
    if (request.method === "GET") return link.fetch("https://scorer/health");
    const body = await readBody(request);
    if (body === null) return reply(413, "body over 1 MiB");
    return link.fetch("https://scorer/runnable", { method: "POST", body });
  },
};
