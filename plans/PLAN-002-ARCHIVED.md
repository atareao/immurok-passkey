# PLAN-002 — Fase 2: Cifrado en reposo y credenciales residentes

Issue: [#3](https://github.com/atareao/immurok-passkey/issues/3)
Change OpenSpec: `fase2-cifrado-residente`

## Hitos

- [x] M0 Bootstrap del change OpenSpec (`openspec new change fase2-cifrado-residente`)
- [x] M1 Cifrado en reposo — age/rage + Argon2id (derivación PIN) + migración automática
- [x] M2 Credenciales residentes (discoverable) — storage flag, índice rpId/userHandle, flow usernameless
- [x] M3 Extensión MV3 — UI selección credencial, `mediation: conditional`, empaquetado stores
- [x] M4 Publicación Chrome Web Store + Firefox AMO (manifiesto MV3, iconos, revisión)
- [x] M5 Tests: unit (crypto/storage), integración (E2E usernameless), propiedad (migración idempotente)
- [x] M6 Documentación: `docs/fase2-cifrado-residente.md`, `docs/fase2-publicacion-stores.md`
- [x] M7 OpenSpec archive + PR a `development`

## Referencias

- Plan canónico: `PLAN.md` (actualizado tras aprobación spec)
- Documentación: `docs/fase2-cifrado-residente.md`, `docs/fase2-publicacion-stores.md`
- Tareas TDD: `openspec/changes/fase2-cifrado-residente/tasks.md`
- Diseño: `openspec/changes/fase2-cifrado-residente/design.md`
- Fase 1 completada: PR #2, OpenSpec archivado (8 deltas en `openspec/specs/`)

## Cierre

Completado el 2026-12-06. PR #4 fusionado en `development` (commit `6f2158c`).
Verificación final: 237 tests Rust + 63 tests extensión; CI `rust` y `extension` en verde.
