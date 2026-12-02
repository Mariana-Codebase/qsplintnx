# Demo signing keys

**These are public demo keys, not secrets.** `demo.key` is committed only so
anyone can reproduce ruleset signing for the demo, which also means anyone can
sign a ruleset that a demo build of `splintd` accepts. Never deploy a build that
trusts this key.

- `demo.key` - 64-byte Ed25519 secret key (seed + public key).
- `demo.pub` - 32-byte Ed25519 public key.

The committed keyring (`include/splint/splint_pubkey.h`) holds only `demo.pub`
and flags it as a demo key, so:

- `make qnx PRODUCTION=1` refuses to compile `splintd` against it;
- a demo build prints `WARNING: this build trusts the public demo signing key`
  every time it starts.

For a real deployment, generate your own keys offline and regenerate the keyring:

1. `splint-sign keygen ops-2026`  ->  `ops-2026.key` (secret), `ops-2026.pub`
2. `splint-sign header ops-2026=ops-2026.pub > include/splint/splint_pubkey.h`
   (add more `ID=PUBFILE` arguments and `--min-signers N` for rotation or
   two-person signing)
3. `make qnx PRODUCTION=1`
4. `splint-sign sign ops-2026.key my.rules`  ->  `my.rules.sig`

`docs/INTEGRITY.md` describes rotation, revocation and co-signing.
