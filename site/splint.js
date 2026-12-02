// QSplintNX core in the browser: a thin wrapper over splint.wasm, which is the
// rule parser, decision engine and Ed25519 verification from src/core compiled
// to WebAssembly by wasm/build.sh. Works in browsers and in Node (wasm/check.mjs).
// SPDX-License-Identifier: Apache-2.0

export const OPS = ["open", "read", "write", "devctl", "lseek", "close", "other"];

export async function loadSplint(source) {
  const bytes = source instanceof ArrayBuffer || ArrayBuffer.isView(source)
    ? source
    : await (await fetch(source)).arrayBuffer();
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const x = instance.exports;
  const enc = new TextEncoder(), dec = new TextDecoder();
  const mem = () => new Uint8Array(x.memory.buffer);

  function put(bytes) {
    const p = x.pg_alloc(bytes.length + 1);
    mem().set(bytes, p);
    mem()[p + bytes.length] = 0;
    return p;
  }
  function str(p) {
    const m = mem();
    let e = p;
    while (m[e]) e++;
    return dec.decode(m.subarray(p, e));
  }
  function withMsg(msg, fn) {
    const data = msg.data || new Uint8Array(0);
    const pd = put(data), pp = put(enc.encode(msg.path || "")), pc = put(enc.encode(msg.client || ""));
    try {
      const len = msg.len ?? data.length;
      const declared = msg.declared ?? len;
      return fn([OPS.indexOf(msg.op), msg.dcmd >>> 0, declared >>> 0, len >>> 0, pd, data.length,
        pp, pc, msg.uid >>> 0, msg.gid >>> 0, msg.nowMs ?? 0]);
    } finally {
      x.pg_free(pd); x.pg_free(pp); x.pg_free(pc);
    }
  }

  return {
    /** Parse and activate rules. Returns {ok, version, patches, profiles, learn} or {ok:false, line, col, message}. */
    load(text) {
      const b = enc.encode(text), p = put(b);
      const r = x.pg_load(p, b.length);
      x.pg_free(p);
      if (r !== 0) return { ok: false, line: x.pg_err_line(), col: x.pg_err_col(), message: str(x.pg_err_msg()) || "out of memory" };
      return { ok: true, version: x.pg_version(), patches: x.pg_npatch(), profiles: x.pg_nprofile(), learn: !!x.pg_learn() };
    },
    /** Parse without activating. Returns {ok, version, patches, profiles} or {ok:false, line, col, message}. */
    check(text) {
      const b = enc.encode(text), p = put(b);
      const r = x.pg_check(p, b.length);
      x.pg_free(p);
      if (r !== 0) return { ok: false, line: x.pg_err_line(), col: x.pg_err_col(), message: str(x.pg_err_msg()) };
      return { ok: true, version: x.pg_chk_version(), patches: x.pg_chk_npatch(), profiles: x.pg_chk_nprofile() };
    },
    /** Check a .sig file (one or more 64-byte signatures) over the exact text against splintd's keyring. */
    verify(textOrBytes, sig) {
      const b = typeof textOrBytes === "string" ? enc.encode(textOrBytes) : textOrBytes;
      if (!sig || sig.length === 0 || sig.length % 64 !== 0) return false;
      const p = put(b), s = put(sig);
      const r = x.pg_verify(p, b.length, s, sig.length);
      x.pg_free(p); x.pg_free(s);
      return r === 0;
    },
    /** Decide one message the way splintd would. */
    decide(msg) {
      const block = withMsg(msg, (a) => x.pg_decide(...a));
      return {
        action: block === 1 ? "block" : "allow",
        reason: str(x.pg_v_reason()),
        errno: str(x.pg_v_err()),
        rule: str(x.pg_v_rule()),
        line: x.pg_v_line(),
        log: !!x.pg_v_log(),
        wouldBlock: !!x.pg_v_would_block(),
      };
    },
    /** Run the decision n times; returns elapsed ms measured by the caller's clock. */
    bench(msg, n, now = () => performance.now()) {
      return withMsg(msg, (a) => {
        const t0 = now();
        x.pg_bench(n, ...a);
        return now() - t0;
      });
    },
    stats() {
      const s = new Uint32Array(x.memory.buffer, x.pg_stats(), 6);
      return { decided: s[0], allowed: s[1], blocked: s[2], logged: s[3], rateLimited: s[4], wouldBlock: s[5] };
    },
  };
}
