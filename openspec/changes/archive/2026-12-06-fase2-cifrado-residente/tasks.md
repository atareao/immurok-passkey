# Tasks — Fase 2: cifrado en reposo y credenciales residentes

> Stack real: Rust 2024 + rusqlite síncrono; extensión vanilla JS MV3 (sin build).
> Estado final: Rust 237 tests, extensión 63 tests, clippy/fmt/ext-check limpios.

## M0: Bootstrap — HECHO
- [x] Issue #3, `plans/PLAN-002.md`, change OpenSpec (proposal + 4 specs + tasks)
- [x] Rama `feature/fase2-cifrado-residente` desde `development`

## M1: Crypto — age + Argon2id (TDD) — HECHO
- [x] RED→GREEN→REFACTOR: `MasterKey` (Zeroize), `Argon2Params`, `EncryptedBlob`,
  `AgeEncryptor::{derive_master_key,from_master_key_with_salt,encrypt,decrypt,rotate_pin}`
- [x] Errores `InvalidPin`/`DecryptionFailed`/`CryptoError`
- [x] 21 tests crypto, clippy/fmt limpios

## M1b: Storage — cifrado + migración + discoverable — HECHO
- [x] Esquema v2, `storage_config` (schema_version/kdf_salt/canary)
- [x] `unlock`, `migrate_to_encrypted` (idempotente), `insert_with`, `list_discoverable`,
  `find_discoverable_by_id_with`
- [x] PIN por petición sin caché de clave; compat Fase 1

## M1c: crypto hardening (auditoría) — HECHO
- [x] rotate_pin devuelve encryptor (sin mutar); canario obligatorio (`RotationSet`)
- [x] sin salt en `EncryptedBlob`; `from_master_key` retirado; `Debug` redactado; cotas Argon2;
  límite de tamaño en decrypt; tests adicionales

## M2: Bridge usernameless (TDD) — HECHO
- [x] `discoverable` (PIN validado), `get` con `credentialId`+`pin` (firma en host, sin fuga),
  `SELECTION_REQUIRED`, `create` con `residentKey` → discoverable
- [x] `cancel` no-op; `wants_resident` estricto; bump tras firma; tests cross-RP + create-v2
- [x] Sin bits RFU en authData (residencia vía `credProps.rk`)

## M3: Extensión vanilla JS (TDD) — HECHO
- [x] `inject.js` hook usernameless/conditional, mapeo `residentKey`; fallback intacto
- [x] `content.js` PinPrompt + CredentialPicker (Shadow DOM, a11y), escudo de eventos
  (PIN no llega a `document`), PIN-retry, validación, `rpId`↔origin
- [x] `background.js` `discoverable`, promise `browser.*`/callback `chrome.*`, validación
- [x] 53→ tests verdes; `just ext-check` OK

## M4: Publicación stores — HECHO
- [x] Manifest MV3 v0.2.0, permisos mínimos, background dual (Chrome/AMO), iconos 16/32/48/128
- [x] `make-icons.mjs`, `zip.mjs`, `package.mjs` (zip reproducible, sin deps)
- [x] `docs/fase2-publicacion-stores.md`, `release.yml`, `ci.yml`; 63 tests extension

## M5: E2E usernameless + rotación (TDD) — HECHO
- [x] `CredentialStore::rotate_pin` atómica (transacción, salt invariante, rollback)
- [x] `tests/e2e_usernameless.rs` (firma verificada p256, sign_count++, cross-RP, disco)
- [x] `tests/e2e_pin_rotation.rs`; `tests/storage/pin_rotation.rs`

## M6: Documentación — HECHO
- [x] `docs/fase2-cifrado-residente.md`
- [x] `docs/fase2-publicacion-stores.md`

## M7: Consolidación y PR — EN CURSO
- [x] Versiones sincronizadas (crate + manifest → 0.2.0)
- [ ] `openspec archive fase2-cifrado-residente`
- [ ] Commit gitmoji + push + PR a `development`
- [ ] Renombrar `plans/PLAN-002.md` → `-ARCHIVED` tras merge
