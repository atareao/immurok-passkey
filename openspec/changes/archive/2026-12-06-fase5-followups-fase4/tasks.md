# Tasks — fase5-followups-fase4

> TDD estricto. Sin `unwrap/expect/panic` en producción, sin `unsafe`. Issue #10.

## M0 — Bootstrap
- [x] Change OpenSpec y rama `feature/fase5-followups-fase4`
- [x] `plans/PLAN-005.md`

## M1 — RED: tests de la feature `tpm2`
- [x] Test: con `--no-default-features`, `resolve_session` con proveedor `tpm2` ⇒ `UNLOCK_UNAVAILABLE` / `built without tpm2 support`
- [x] Test: con `--no-default-features`, `unlock set-tpm2` ⇒ código ≠ 0, mensaje y almacén intacto
- [x] Test: `UnlockProvider::Tpm2` se sigue parseando y `unlock provider` lo reporta en ambos builds

## M2 — GREEN: feature de cargo
- [x] `tss-esapi` opcional + `[features] default = ["tpm2"]`, `tpm2 = ["dep:tss-esapi"]`
- [x] Gatear `src/crypto/tpm_provider.rs` (módulo y re-exports) y la rama TPM de `src/crypto/mod.rs`
- [x] Gatear la rama `Tpm2` de `resolve_session` en `src/webauthn/flow.rs` con el error de "sin soporte"
- [x] Gatear `unlock set-tpm2` en la CLI con mensaje y exit code accionables

## M3 — Gatear los tests que asumen TPM
- [x] `tests/tpm_provider.rs` y `tests/bridge_tpm.rs`: `#![cfg(feature = "tpm2")]`
- [x] `tests/storage/rekey.rs` y `tests/cli_unlock.rs`: `#[cfg(feature = "tpm2")]` por test
- [x] Verificar `cargo test --all --no-default-features` en verde

## M4 — CI matriz
- [x] Job actual intacto (features por defecto)
- [x] Job nuevo `--no-default-features`: solo `libdbus-1-dev` + `pkg-config`, clippy y test

## M5 — RED: `key_epoch`
- [x] Test: abrir almacén v2 ⇒ `user_version = 3`, `key_epoch = 0`, credenciales intactas
- [x] Test: `rekey` exitoso incrementa el epoch; `rekey` fallido no lo cambia
- [x] Test: sesión retenida + `rekey` + `INSERT` ⇒ `EpochConflict`, 0 filas, almacén sano

## M6 — GREEN: esquema v3 y guarda
- [x] `SCHEMA_VERSION = 3` + migración v2→v3 (`ALTER TABLE storage_config ADD COLUMN key_epoch`)
- [x] `CredentialStore::key_epoch()` con default 0
- [x] `rekey` incrementa `key_epoch` en su transacción
- [x] `insert_credential` recibe `expected_epoch` y lo verifica dentro de la transacción
- [x] `resolve_session` devuelve el epoch y `create` lo propaga
- [x] Mapeo `Error::EpochConflict` → `STORAGE_ERROR` con mensaje `rekey conflict: ...`

## M7 — Refactor y documentación
- [x] Quitar de `docs/unlock-providers.md` la nota "cierra el navegador antes de cambiar de proveedor"
- [x] Documentar la matriz de compilación (feature ↔ dependencias) en `docs/unlock-providers.md` y README
- [x] `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` en ambas configuraciones

## M8 — Cierre
- [x] `cargo test --all` y `cargo test --all --no-default-features` en verde
- [x] `just ext-check && just ext-test` sin regresiones
- [x] Auditoría `@rust-reviewer`, PR a `development`, `docs/fase5-followups-fase4.md`, archivar el change
