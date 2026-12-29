// Runs the Worker locally and stands in for the machine that runs the model.
// Usage: node test.mjs (needs wrangler on the PATH)
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

const PORT = 8799;
const url = `http://127.0.0.1:${PORT}`;
const KEY = "k".repeat(40);
const times = JSON.stringify({ beat: 2, every: 1, away: 3, limit: 20, stale: 60 });
const sleep = (s) => new Promise((r) => setTimeout(r, s * 1000));
let wrangler;

before(async () => {
  const state = mkdtempSync(join(tmpdir(), "worker-"));
  wrangler = spawn("wrangler", ["dev", "--port", PORT, "--persist-to", state, "--var", `KEY:${KEY}`, "--var", `TIMES:${times}`],
    { cwd: import.meta.dirname, stdio: "ignore", detached: true });
  for (let i = 0; i < 60; i++) {
    if (await fetch(`${url}/health`).then((r) => r.ok, () => false)) return;
    await sleep(0.5);
  }
  throw new Error("wrangler did not start");
});
after(() => process.kill(-wrangler.pid));

const ip = (n) => ({ "CF-Connecting-IP": `192.0.2.${n}` });
const post = (body, n = 1) => fetch(`${url}/runnable`, { method: "POST", body, headers: ip(n) });

function machine(onJob, key = KEY) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${PORT}/connect`, { headers: { Authorization: `Bearer ${key}`, "X-Adapter-Hash": "0xab" } });
    ws.onopen = () => resolve(ws);
    ws.onerror = () => reject(new Error("refused"));
    ws.onmessage = ({ data }) => {
      const cut = data.indexOf("\n");
      if (cut > 0) onJob(data.slice(0, cut), data.slice(cut + 1), (status, body) => ws.send(`${data.slice(0, cut)} ${status}\n${body}`));
    };
  });
}

test("other routes do not exist", async () => {
  for (const [method, path] of [["GET", "/"], ["GET", "/runnable"], ["POST", "/health"], ["PUT", "/connect"], ["GET", "/../key"]]) {
    assert.equal((await fetch(url + path, { method })).status, 404);
  }
});

test("the connection needs the key", async () => {
  await assert.rejects(machine(() => {}, "wrong"));
  await assert.rejects(machine(() => {}, ""));
  assert.equal((await fetch(`${url}/connect`)).status, 401);
  assert.equal((await fetch(`${url}/connect`, { headers: { Authorization: `Bearer ${KEY}` } })).status, 426);
});

test("answers 503 while the machine is away", async () => {
  assert.equal((await (await fetch(`${url}/health`)).json()).ok, false);
  assert.equal((await post("{}")).status, 503);
});

test("passes a batch down and the answer back", async () => {
  const ws = await machine((id, body, answer) => answer(body === "bad" ? 400 : 200, JSON.stringify({ results: [body] })));
  const health = await (await fetch(`${url}/health`)).json();
  assert.deepEqual(health, { ok: true, adapter_hash: "0xab" });
  const res = await post("hello", 2);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { results: ["hello"] });
  assert.equal((await post("bad", 2)).status, 400);
  const many = await Promise.all(["a", "b", "c"].map((b) => post(b, 3).then((r) => r.json())));
  assert.deepEqual(many.map((m) => m.results[0]), ["a", "b", "c"]);
  ws.close();
});

test("a large batch passes and an oversized one is refused", async () => {
  const ws = await machine((id, body, answer) => answer(200, JSON.stringify({ size: body.length })));
  const size = (1 << 20) - 1;
  assert.deepEqual(await (await post("x".repeat(size), 4)).json(), { size });
  assert.equal((await post("x".repeat((1 << 20) + 1), 4)).status, 413);
  ws.close();
});

test("a slow batch is kept open and is still valid JSON", async () => {
  const ws = await machine((id, body, answer) => setTimeout(() => answer(200, '{"results":[]}'), 4500));
  const start = Date.now();
  const res = await post("slow", 5);
  assert.ok(Date.now() - start < 4000, "headers arrive before the answer");
  const text = await res.text();
  assert.match(text, /^ {2,}\{/);
  assert.deepEqual(JSON.parse(text), { results: [] });
  ws.close();
});

test("a slow batch that fails breaks the connection", async () => {
  const ws = await machine((id, body, answer) => setTimeout(() => answer(503, '{"error":"x"}'), 3500));
  await assert.rejects(post("fails", 6).then((r) => r.text()));
  ws.close();
});

test("a batch survives a reconnection", async () => {
  const first = await machine(() => first.close());
  const pending = post("again", 7).then((r) => r.json());
  await sleep(1.5);
  const second = await machine((id, body, answer) => answer(200, JSON.stringify({ results: [body] })));
  assert.deepEqual(await pending, { results: ["again"] });
  second.close();
});

test("a fifth batch at once is told to wait", async () => {
  const answers = [];
  const ws = await machine((id, body, answer) => answers.push(answer));
  const four = [1, 2, 3, 4].map((n) => post("x", 20 + n));
  await sleep(0.7);
  assert.equal((await post("x", 30)).status, 503);
  for (const answer of answers) answer(200, "{}");
  for (const res of await Promise.all(four)) assert.equal(res.status, 200);
  ws.close();
});

test("one caller cannot flood the scorer", async () => {
  const ws = await machine((id, body, answer) => answer(200, "{}"));
  const codes = await Promise.all(Array.from({ length: 30 }, () => fetch(`${url}/health`, { headers: ip(99) }).then((r) => r.status)));
  assert.ok(codes.includes(429));
  ws.close();
});

test("the registration page cannot be framed", async () => {
  const res = await fetch(`${url}/register`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get("Content-Security-Policy"), /frame-ancestors 'none'/);
});
