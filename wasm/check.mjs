// WebAssembly half of wasm/check.sh: same cases, same output format.
// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { loadSplint } from "../site/splint.js";

const root = process.argv[2] || ".";
const sp = await loadSplint(readFileSync(`${root}/site/splint.wasm`));
for (const set of ["cve-demo-0042", "stock-ser2", "learned-example", "patch-v1", "patch-v2", "patch-v3", "empty"]) {
  const t = readFileSync(`${root}/demo/rules/${set}.rules`), s = readFileSync(`${root}/demo/rules/${set}.rules.sig`);
  const ok = sp.verify(new Uint8Array(t), new Uint8Array(s)) ? 1 : 0;
  const u = new Uint8Array(t); u[Math.floor(u.length / 2)] ^= 1;
  const bad = sp.verify(u, new Uint8Array(s)) ? 1 : 0;
  console.log(`sig ${set} valid=${ok} tampered=${bad}`);
}
let loaded = "";
for (const raw of readFileSync(`${root}/wasm/cases.txt`, "utf8").split("\n")) {
  if (!raw || raw[0] === "#") continue;
  const [set, op, dcmdS, decl, len, hex, path, client, uid, gid, now] = raw.trim().split(/\s+/);
  if (set !== loaded) {
    const file = set === "payload" ? `${root}/wasm/payload.rules` : `${root}/demo/rules/${set}.rules`;
    const r = sp.load(readFileSync(file, "utf8"));
    if (!r.ok) { console.log(`load ${set} failed: ${r.message}`); process.exit(1); }
    loaded = set;
  }
  const data = hex === "-" ? new Uint8Array(0) : Uint8Array.from(hex.match(/../g).map((h) => parseInt(h, 16)));
  const dcmd = Number(dcmdS) >>> 0;
  const v = sp.decide({ op, dcmd, declared: +decl, len: +len, data, path, client, uid: +uid, gid: +gid, nowMs: +now });
  console.log(`${set} ${op} 0x${dcmd.toString(16)} ${decl} ${len} ${path} -> ${v.action} reason=${v.reason} errno=${v.errno} rule=${v.rule} line=${v.line} log=${v.log ? 1 : 0}`);
}
