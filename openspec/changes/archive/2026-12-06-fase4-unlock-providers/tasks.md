# Tasks — fase4-unlock-providers

> TDD estricto. Sin `unwrap/expect/panic` en producción, sin `unsafe`.

## M0 — Bootstrap
- [x] Issue #9, change OpenSpec, rama `feature/unlock-providers`

## M1 — Modelo de proveedor (Rust, sin dependencias externas)
- [x] `UnlockProvider { Pin, Keyring, Tpm2 }` con parseo/serialización a `storage_config`
- [x] `Warning`/`Error::UnlockUnavailable` → `UNLOCK_UNAVAILABLE` en el wire
- [x] `CredentialStore::provider()` con default `pin` (v2 sin clave) y `pin` para v1
- [x] Tests: proveedor ausente ⇒ `pin`; valor desconocido ⇒ `STORAGE_ERROR`

## M2 — Re-cifrado genérico (reutiliza `RotationSet`)
- [x] `CredentialStore::rekey(&mut self, new_key, provider) -> Result<usize>` atómico
- [x] `rotate_pin` se reimplementa sobre `rekey` y exige proveedor `pin`
- [x] Tests: cambio de clave re-cifra canario + blobs juntos; fallo ⇒ rollback y proveedor intacto

## M3 — Proveedor keyring
- [x] `keyring` 3 con `sync-secret-service`; servicio `immurok-passkey`, cuenta derivada del store
- [x] `KeyringProvider::{load, store_key, remove_key}` con `Zeroizing`
- [x] Tests unitarios con backend simulado (trait) + test real marcado `#[ignore]` para el escritorio

## M4 — Proveedor TPM2
- [x] Sondeo de viabilidad: `tss-esapi` (libtss2 presente) vs `systemd-creds`
      → decisión en `docs/unlock-providers.md`
- [x] Sellar/desellar 32 bytes con SRK; blob `0600`; error `UNLOCK_UNAVAILABLE` si no hay TPM
- [x] Tests: round-trip con TPM real (`#[ignore]`) y fallo controlado sin dispositivo (mock)

## M5 — Resolución por proveedor en el flujo
- [x] `resolve_session` → clave del proveedor; `pin` ignorado con keyring/tpm2
- [x] `discoverable`, `create`, `get`: `UNLOCK_UNAVAILABLE` propagado sin filtrar datos
- [x] Tests: create/get sin PIN con keyring; get con PIN y keyring; TPM sin acceso

## M6 — CLI `unlock`
- [x] `unlock provider` (solo lectura) y `unlock set-pin|set-keyring|set-tpm2`
- [x] PIN por stdin cuando el proveedor actual o el nuevo sea `pin`; sin eco en TTY
- [x] Códigos 0/1/2; mensajes con credenciales re-cifradas; sin secretos en salida

## M7 — Extensión
- [x] `UNLOCK_UNAVAILABLE` → aviso y `NotAllowedError` sin PinPrompt (content.js + tests)

## M8 — Documentación y cierre
- [x] `docs/unlock-providers.md`: modelo de amenaza, elección de backend TPM, grupo `tss`,
      cómo volver a `pin`, qué pasa si se borra la entrada del keyring
- [x] `cargo test --all`, clippy `-D warnings`, fmt, `just ext-check`, `just ext-test`
- [x] Auditoría `rust-reviewer` + `react-reviewer` (si toca UI): 1 bloqueante + 5 mayores +
      11 menores corregidos; segunda pasada aprobada
- [x] E2E manual: pin → keyring (sin PIN en create/get) → tpm2 → pin de nuevo (TPM2 tras
      `usermod -aG tss`)
  - Evidencia: 11 credenciales, 11 cifradas, 0 en claro; `provider=pin` al terminar;
    `master.key.tpm` y la entrada del keyring eliminados al volver a `pin`.
- [x] `openspec archive`, commit gitmoji, PR a `development`, archivar el plan
