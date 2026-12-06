# Fase 5 — Follow-ups de la Fase 4 (`tpm2` opcional y `key_epoch`)

Cierra las dos deudas de la auditoría de la Fase 4 (issue #10):

1. `tss-esapi` deja de ser dependencia obligatoria: el TPM pasa a ser una feature de cargo
   `tpm2`, incluida en `default`, para que una máquina sin `libtss2` pueda compilar y ejecutar
   el host con proveedor `pin` o `keyring`.
2. `key_epoch` en `storage_config` (esquema v3) impide que una escritura en vuelo tras un
   `rekey` se persista con la clave vieja e indescifrable.

## Ficheros implicados

| Fichero | Cambio |
|---|---|
| `Cargo.toml` | `tss-esapi` opcional; `[features] default = ["tpm2"]`, `tpm2 = ["dep:tss-esapi"]` |
| `src/crypto/mod.rs` | módulo y re-exports de `tpm_provider` bajo `#[cfg(feature = "tpm2")]` |
| `src/storage/sqlite.rs` | esquema v3, migración v2→v3, `key_epoch()`, incremento en `rekey`, inserción condicionada al epoch, `resolve_session` devuelve epoch y proveedor |
| `src/error.rs` | `Error::EpochConflict` → wire `STORAGE_ERROR` con mensaje `rekey conflict: ...` |
| `src/main.rs` | `unlock set-tpm2` sin feature falla antes de abrir el almacén |
| `src/cli/unlock.rs` | `unlock provider` informa de `key_epoch`; `set-tpm2` dual con/sin feature |
| `src/cli/pin.rs` | `MigrationReport.already_v3` |
| `tests/tpm2_feature_gate.rs` | gating de la feature (nuevo) |
| `tests/host_loop.rs` | `create` tras `rekey` ⇒ `STORAGE_ERROR` / `rekey conflict` |
| `tests/storage/{migration,rekey}.rs`, `tests/cli_unlock.rs` | v3, epoch, gating TPM |
| `.github/workflows/ci.yml` | job `rust-no-default-features` |
| `docs/unlock-providers.md`, `README.md` | matriz de compilación; retirada de la nota «cierra el navegador» |

## Cómo funciona

### Feature `tpm2`

- `UnlockProvider::Tpm2` y su parseo **no** se gatean: el valor persistido en
  `storage_config.provider` se sigue leyendo y reportando en cualquier build.
- Lo gateado es la implementación: `tpm_provider`, las ramas TPM de `resolve_session` y
  `unlock set-tpm2`.
- Compilado con `--no-default-features`, el binario no enlaza `libtss2` (verificado con `ldd`):
  - `unlock set-tpm2` devuelve `built without tpm2 support`, exit ≠ 0, **sin abrir** el almacén
    (no pide PIN ni migra el esquema).
  - Proveedor `tpm2` persistido ⇒ `resolve_session` responde `UNLOCK_UNAVAILABLE` con ese
    mensaje; no hay fallback a texto claro.

### `key_epoch`

- `storage_config.key_epoch INTEGER NOT NULL DEFAULT 0`; `SCHEMA_VERSION` = 3. Un almacén v2 se
  migra al abrir con un `ALTER TABLE` dentro de `BEGIN IMMEDIATE`, sin re-cifrar y sin pedir
  secretos. Un v1 nunca se marca como cifrado.
- `rekey` incrementa `key_epoch` en la misma transacción que re-cifra canario y blobs y cambia
  `provider`. Si falla, no cambia nada.
- `resolve_session` captura el epoch y lo propaga al `create`; la inserción es un único
  `INSERT ... SELECT ... WHERE (SELECT MAX(key_epoch) FROM storage_config) = ?`, atómico bajo el
  write-lock de SQLite. `changed == 0` ⇒ `EpochConflict`, cero filas escritas.
- El conflicto llega a la extensión como `STORAGE_ERROR` con mensaje `rekey conflict: ...`; la
  extensión no cambia (ya tenía camino de error) y no se reintenta automáticamente.

## Configuración y despliegue

```bash
cargo build                      # con tpm2 (por defecto): libtss2-dev + libdbus-1-dev + pkg-config
cargo build --no-default-features # sin tpm2: solo libdbus-1-dev + pkg-config
```

No hay migración manual: el esquema sube a v3 al abrir el almacén. Los blobs, el canario y el
PIN siguen siendo válidos. La CI ejecuta clippy y tests en ambas configuraciones.

## Decisiones

- **`tpm2` en `default`**: mantiene el comportamiento actual para quien ya usa TPM y evita un
  flag extra en el caso mayoritario; `--no-default-features` es la vía explícita para
  despliegues sin TPM.
- **Esquema v3 en vez de columna tolerante a ausencia**: una migración explícita es más simple
  de razonar y de testear que un `COALESCE` permanente en cada consulta.
- **Guarda en el `INSERT` y no re-chequeo en el host**: la comprobación debe ocurrir donde se
  escribe; un chequeo previo en el host seguiría teniendo ventana.
- **`STORAGE_ERROR` sin código wire nuevo**: evita tocar la extensión y su matriz de errores;
  el mensaje `rekey conflict` es estable para logs y soporte.

## Follow-ups

- Reintento automático de la extensión (una vez) ante `rekey conflict`.
- Política de PCR del TPM.
- Unificación de la doble forma de respuesta (compatibilidad Fase 1).
- `libtss2` sigue siendo dependencia dinámica cuando `tpm2` está activo; documentado en la
  matriz.
