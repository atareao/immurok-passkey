# Follow-ups de la Fase 4: feature de cargo `tpm2` y `key_epoch`

## Why

La auditoría de la Fase 4 dejó dos deudas que no bloqueaban la entrega pero sí la calidad del
producto:

1. `tss-esapi` es dependencia obligatoria, así que una máquina sin `libtss2` no arranca el host
   aunque use proveedor `pin` o `keyring` (falla el loader dinámico). El TPM debe ser una
   capacidad compilable, no un requisito de despliegue.
2. `rekey` cambia clave y `provider` en una transacción, pero el host resuelve la clave por
   frame sin comprobar la generación: un `create` en vuelo puede cifrarse con la clave vieja y
   quedar indescifrable. Hoy se mitiga con la nota operativa "cierra el navegador antes de
   cambiar de proveedor".

Ambas deudas están registradas en el issue #10.

## What Changes

### A. Feature de cargo `tpm2` (incluida en `default`)

- `tss-esapi` pasa a `optional = true`; se añade `[features] default = ["tpm2"]` y
  `tpm2 = ["dep:tss-esapi"]`.
- `UnlockProvider::Tpm2` se sigue parseando y reportando siempre (el formato de
  `storage_config.provider` no cambia). Lo que se gatea es la implementación, no el modelo.
- Compilado con `--no-default-features`:
  - `unlock set-tpm2` falla con el mensaje `built without tpm2 support` y código de salida
    distinto de 0, sin tocar el almacén.
  - La rama `Tpm2` de `resolve_session` responde `UNLOCK_UNAVAILABLE` con el mismo mensaje.
  - `unlock provider` sigue funcionando y reporta `tpm2` si ese es el proveedor activo.
- Tests que requieren TPM se gatean con `#[cfg(feature = "tpm2")]`: por fichero completo cuando
  todo el target necesita TPM (`tests/tpm_provider.rs`, `tests/bridge_tpm.rs`) y por test
  individual donde el fichero es mixto (`tests/storage/rekey.rs`, `tests/cli_unlock.rs`).
- CI en dos jobs Rust: el actual (features por defecto) y uno nuevo con
  `--no-default-features` que solo instala `libdbus-1-dev`/`pkg-config` y ejecuta
  `cargo clippy --all-targets --no-default-features -- -D warnings` y
  `cargo test --all --no-default-features`.
- Documentar la matriz de compilación (feature ↔ dependencias del sistema) en
  `docs/unlock-providers.md` y en las instrucciones de build del README.

### B. `key_epoch` (guarda de generación de la clave)

- `storage_config` gana la columna `key_epoch INTEGER NOT NULL DEFAULT 0`; el esquema sube a
  **v3** con migración automática v2→v3 (solo `ALTER TABLE`, sin re-cifrado).
- `rekey` incrementa `key_epoch` en la **misma** transacción que re-cifra canario y blobs y
  actualiza `provider`. Si la transacción falla, ni la clave ni el epoch cambian.
- El host captura el epoch al derivar la sesión y lo verifica **dentro** de la transacción que
  inserta la credencial. Si no coincide, hace rollback y responde `STORAGE_ERROR` con un mensaje
  estable que empieza por `rekey conflict`, sin escribir ninguna fila.
- Al existir la guarda, se elimina la nota "cierra el navegador antes de cambiar de proveedor"
  de `docs/unlock-providers.md`.

## Impact

- Capabilities afectadas: `credential-store` (esquema v3, epoch, insert verificado),
  `native-messaging` (sesión ligada a la generación, conflicto ruidoso), `cli-install`
  (matriz de build y mensaje sin TPM2).
- Ficheros previstos: `Cargo.toml`, `src/crypto/mod.rs` y `src/crypto/tpm_provider.rs`,
  `src/webauthn/flow.rs`, `src/storage/sqlite.rs`, `src/main.rs` (mapeo de errores),
  `tests/tpm_provider.rs`, `tests/bridge_tpm.rs`, `tests/storage/rekey.rs`, `tests/cli_unlock.rs`,
  `tests/storage/migration.rs`, `.github/workflows/ci.yml`, `docs/unlock-providers.md`.
- Compatibilidad: ningún cambio en el wire ni en el formato de blobs. Un `storage_config` v2 se
  migra a v3 al abrir, con `key_epoch = 0`, sin re-cifrar y sin pedir PIN extra.
- La extensión **no cambia** en este change: el conflicto llega como `STORAGE_ERROR` y ya tiene
  camino de error.
- Fuera de alcance (siguen como follow-ups): reintento automático de la extensión ante
  `rekey conflict`, política de PCR del TPM y unificación de la doble forma de respuesta.
