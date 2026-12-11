# Tasks — invalid-state-fallback

> TDD estricto. Extensión: `just ext-check` y `just ext-test`. Sin `unwrap/expect` en producción.

## M0 — Bootstrap
- [x] Issue #21, change OpenSpec, rama `feature/invalid-state-fallback`

## M1 — RED (tests primero)
- [x] Test en `extension/test/unit/inject.test.js`: `create` con respuesta `INVALID_STATE` ⇒ el hook invoca el fallback y NO reenvía al puente (falla en rojo)
- [x] `just ext-test`: el test nuevo falla y el resto sigue verde

## M2 — GREEN (implementación mínima)
- [x] `extension/inject.js`: quitar la rama `INVALID_STATE` de "no fallback"; cae al `delegate(fallback, options)` común
- [x] `just ext-test` 100% verde; `just ext-check` (node --check + jq) OK

## M3 — REFACTOR y docs
- [x] Ajustar comentario de `handle` (ya no hay excepción para `INVALID_STATE`)
- [x] `docs/webauthn-bridge.md`: tabla de códigos (`INVALID_STATE` ahora con fallback) y nota de limitaciones
- [x] `just ext-check`, `just ext-test`

## M4 — Verificación
- [x] `cargo test --all`, `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` (sin regresión)
- [x] Auditoría `react-reviewer` sobre el cambio de la extensión
- [ ] E2E manual: RP con credencial de immurok ya registrada → *Add passkey* → aparece el selector nativo y se puede añadir una passkey de respaldo (Bitwarden/otra)

## M5 — Cierre
- [x] `openspec archive invalid-state-fallback`, commit gitmoji, PR a `development`
- [x] Archivar `plans/PLAN-006.md`
