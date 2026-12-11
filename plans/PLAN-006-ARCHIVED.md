# PLAN-006 — Fallback en INVALID_STATE (issue #21)

Issue: #21 · Change OpenSpec: `invalid-state-fallback` · Rama: `feature/invalid-state-fallback`

## Objetivo

Permitir passkeys de respaldo: cuando immurok ya tiene una credencial para un RP, que
*Add passkey* no aborte en el cliente sino que haga fallback al método nativo, para que
otro proveedor (Bitwarden, llave física, otra máquina) pueda registrar una passkey.
El host sigue siendo el único guard de duplicados (`excludeCredentials` en
`src/webauthn/flow.rs`), que no persiste credencial al responder `INVALID_STATE`.

## Contratos

- `extension/inject.js`: `handle()` deja de lanzar `DOMException InvalidStateError` ante
  `error.code === "INVALID_STATE"`; cae al `return delegate(fallback, options)` común.
- Sin cambios en el host Rust ni en el wire `{code, message}`.
- Se mantienen **sin fallback** por seguridad: reconstrucción fallida tras `ok:true` en
  `create` (`UnknownError`), `BRIDGE_TIMEOUT` en `create`, `UNLOCK_UNAVAILABLE`,
  `CANCELLED`, `INVALID_PIN`.

## Hitos

### M0 — Bootstrap
Issue #21, change OpenSpec `invalid-state-fallback`, rama `feature/invalid-state-fallback`.

### M1 — RED
Tests en `extension/test/unit/inject.test.js`: `create`/`get` + `INVALID_STATE` ⇒ fallback
nativo (`"native-create"`/`"native-get"`) y `posts.length === 1` (sin reenvío al puente).

### M2 — GREEN
`extension/inject.js`: eliminada la rama `INVALID_STATE`; fallback común. `just ext-test`
72/72, `just ext-check` OK.

### M3 — REFACTOR y docs
Comentarios de cabecera y de `handle` actualizados; `docs/webauthn-bridge.md` (tabla de
códigos, párrafo de fallback y decisión D7).

### M4 — Verificación
`cargo test --all`, `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`
sin regresión; auditoría `react-reviewer` **APROBADA** (sin bloqueantes).

### M5 — Cierre
`openspec archive invalid-state-fallback`, commit gitmoji, PR a `development`.

## Resultado

- `extension/inject.js` — fallback en `INVALID_STATE`.
- `extension/test/unit/inject.test.js` — 2 tests nuevos.
- `docs/webauthn-bridge.md` — tabla de códigos y decisión D7 actualizadas.
- E2E manual (selector nativo → passkey de respaldo) queda como verificación del usuario.
