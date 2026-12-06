# PLAN-004 — Proveedores de desbloqueo (keyring y TPM2)

- **Issue:** [#9](https://github.com/atareao/immurok-passkey/issues/9)
- **Change OpenSpec:** `fase4-unlock-providers`
- **Rama:** `feature/unlock-providers` (desde `development`)
- **Motivo:** con el almacén cifrado (v2) el PIN se exige en cada `create`/`get`/`discoverable`;
  se quiere desbloquear sin PIN sin renunciar al cifrado en reposo.

## Objetivo

Abstraer el origen de la clave maestra en un proveedor (`pin`, `keyring`, `tpm2`), mantener el
formato de los blobs y garantizar que cambiar de proveedor re-cifra todo o nada. Nuevo subcomando
`immurok-passkey unlock provider|set-pin|set-keyring|set-tpm2`.

## Hitos

- [x] M0 Bootstrap: issue #9, change `fase4-unlock-providers`, rama `feature/unlock-providers`
- [x] M1 Modelo de proveedor + `UNLOCK_UNAVAILABLE` + `CredentialStore::provider()`
- [x] M2 `rekey` genérico atómico; `rotate_pin` restringido a proveedor `pin`
- [x] M3 Proveedor `keyring` (crate `keyring` 3, `sync-secret-service`)
- [x] M4 Proveedor `tpm2` (sondeo `tss-esapi` vs `systemd-creds`; sello/desello de 32 bytes)
- [x] M5 Resolución de sesión por proveedor en `flow.rs` (PIN ignorado con keyring/tpm2)
- [x] M6 CLI `unlock` con PIN por stdin y códigos 0/1/2
- [x] M7 Extensión: `UNLOCK_UNAVAILABLE` sin PinPrompt, rechazo `NotAllowedError`
- [x] M8 Docs, auditoría y E2E manual (cierre: archive + PR en curso)

## Criterios de aceptación

- Con `keyring` o `tpm2`: `create`/`get`/`discoverable` sin PIN y credenciales cifradas
  (`private_key_der` NULL).
- Cambio de proveedor atómico: fallo ⇒ store byte-idéntico y proveedor anterior vigente.
- Material no disponible ⇒ `UNLOCK_UNAVAILABLE`; nunca degrada a claro ni a otro proveedor.
- `pin rotate`/`pin migrate` solo con proveedor `pin`.
- Clave maestra fuera de logs, `Debug` y argv.
- `cargo test --all`, clippy `-D warnings`, fmt, `just ext-check`, `just ext-test` en verde.

## Prerrequisitos operativos

- Keyring: `org.freedesktop.secrets` activo (gnome-keyring) — ya disponible.
- TPM2: `sudo usermod -aG tss lorenzo` + relogin para acceder a `/dev/tpmrm0`
  (hoy `lorenzo` no está en el grupo y `systemd-creds --user --with-key=tpm2` lo rechaza).

## Cierre

Completado el 2026-12-06. PR #11 fusionado en `development` (commit `9275c16`).
E2E real sobre la BD: `pin → keyring → tpm2 → pin` sin PinPrompt, 11 credenciales cifradas,
0 en claro, `master.key.tpm` y entrada del keyring eliminados al volver a `pin`.
Verificación final: 355 tests Rust + 69 extensión; clippy/fmt limpios con el toolchain
fijado (1.100.0); CI `rust` y `extension` en verde.
Follow-ups abiertos en #10 (feature de cargo `tpm2` y `key_epoch`).
