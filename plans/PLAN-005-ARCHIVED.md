# PLAN-005 — Follow-ups de la Fase 4 (issue #10)

Issue: #10 · Change OpenSpec: `fase5-followups-fase4` · Rama: `feature/fase5-followups-fase4`

## Objetivo

Cerrar las dos deudas de la auditoría de la Fase 4:

1. `tss-esapi` pasa a feature de cargo `tpm2` incluida en `default`, de modo que un build
   `--no-default-features` funcione sin `libtss2`.
2. `key_epoch` en `storage_config` (esquema v3) para que una escritura en vuelo tras `rekey`
   falle con `STORAGE_ERROR` / `rekey conflict` en lugar de persistir con la clave vieja.

## Contratos

- `Cargo.toml`: `tss-esapi = { version = "7.7.0", optional = true }`,
  `[features] default = ["tpm2"]`, `tpm2 = ["dep:tss-esapi"]`.
- `UnlockProvider` sin cambios de variantes ni de parseo; solo cambia la implementación.

## Hitos

### M1 — Feature `tpm2` (RED → GREEN)
1. Tests RED con `--no-default-features`: `resolve_session` TPM2 ⇒ `UNLOCK_UNAVAILABLE` /
   `built without tpm2 support`; `unlock set-tpm2` ⇒ exit ≠ 0 y almacén intacto; el parseo del
   proveedor sigue funcionando en ambos builds.
2. Gatear con `#[cfg(feature = "tpm2")]`: `src/crypto/tpm_provider.rs`, rama TPM de
   `src/crypto/mod.rs`, rama `Tpm2` de `resolve_session` (`src/webauthn/flow.rs`) y
   `unlock set-tpm2` en `src/main.rs`.
3. Gatear tests: `tests/tpm_provider.rs` y `tests/bridge_tpm.rs` por fichero;
   `tests/storage/rekey.rs` y `tests/cli_unlock.rs` por test individual.
4. Verificación: `cargo test --all` y `cargo test --all --no-default-features` en verde.

### M2 — CI matriz
- Job existente sin cambios (features por defecto, instala `libtss2-dev`).
- Job nuevo `--no-default-features`: instala solo `libdbus-1-dev pkg-config`, ejecuta
  `cargo clippy --all-targets --no-default-features -- -D warnings` y
  `cargo test --all --no-default-features`.

### M3 — `key_epoch` (RED → GREEN)
1. Tests RED: migración v2→v3 (`user_version = 3`, `key_epoch = 0`, blobs intactos);
   `rekey` incrementa el epoch solo con commit; `INSERT` con epoch obsoleto ⇒ `EpochConflict`,
   cero filas escritas y almacén desbloqueable con la clave nueva.
2. `SCHEMA_VERSION = 3`; migración v2→v3 con `ALTER TABLE storage_config ADD COLUMN
   key_epoch INTEGER NOT NULL DEFAULT 0` (sin re-cifrado).
3. `CredentialStore::key_epoch()` (0 en v1/v2 recién migrado).
4. `rekey` incrementa `key_epoch` dentro de la misma transacción.
5. `insert_credential(..., expected_epoch)` re-lee y compara dentro de la transacción; mismatch
   ⇒ rollback + `Error::EpochConflict`.
6. `resolve_session` devuelve `(key, epoch, provider)`; `create` propaga el epoch.
7. Mapeo `Error::EpochConflict` → `STORAGE_ERROR` con mensaje `rekey conflict: ...`.

### M4 — Documentación y limpieza
- Quitar de `docs/unlock-providers.md` la nota "cierra el navegador antes de cambiar de
  proveedor".
- Añadir la matriz de compilación (con/sin `tpm2` ↔ dependencias del sistema) a
  `docs/unlock-providers.md` y al README.
- Crear `docs/fase5-followups-fase4.md` al cerrar.

## Verificación final

```bash
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test --all
cargo test --all --no-default-features
just ext-check && just ext-test
```

## Criterios de aceptación

- [ ] `cargo build --no-default-features` en una máquina sin `libtss2` arranca el host con
      proveedor `pin`/`keyring`.
- [ ] `unlock set-tpm2` sin feature: mensaje `built without tpm2 support`, exit ≠ 0.
- [ ] Almacén v2 migra a v3 sin re-cifrar y sin pedir secretos.
- [ ] `create` en vuelo tras `rekey` falla ruidosamente y no deja fila.
- [ ] CI verde en ambas configuraciones; extensión sin regresiones (69 tests).
- [ ] PR a `development` con conventional commit gitmoji; issue #10 cerrado.

## Follow-ups que NO entran

- Reintento automático de la extensión ante `rekey conflict`.
- Política de PCR del TPM.
- Unificación de la doble forma de respuesta (compat Fase 1).
