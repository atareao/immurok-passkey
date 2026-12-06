# Handoff — immurok-passkey — 2026-12-06 (Fase 5 fusionada en development)

## Objetivo
Puente WebAuthn/Passkey (Native Messaging MV3) para el autenticador biométrico immurok (BLE) en Linux.

## Estado
- Fases 2, 3 y 4 fusionadas (PRs #4, #7/#8, #11/#12).
- **Fase 5** (issue #10): `tpm2` opcional + `key_epoch`, **fusionada** en `development`
  (PR #13 → `3c42172`; change archivado, plan en `plans/PLAN-005-ARCHIVED.md`).
- Fix del test flaky del epoch: PR #15 → `a34a89f` (issue #14 cerrado). `development` verde en
  3 pasadas consecutivas de `cargo test --all`.
- Tests: **367 Rust** con features por defecto (2 `#[ignore]` contra TPM/keyring reales),
  **340** con `--no-default-features`, **69 extensión**. Toolchain 1.100.0 (`rust-toolchain.toml`).
- **Store real**: `encrypted (schema v3)`, provider `keyring`, `key_epoch` incrementando en cada
  `rekey`, 11 credenciales, 0 en claro.
- `libtss2` solo se enlaza con la feature `tpm2` (default). Sin ella: `set-tpm2` y provider `tpm2`
  fallan con `built without tpm2 support`; el resto (pin/keyring) funciona.

## Modelo de desbloqueo
| Proveedor | Clave maestra | PIN |
|---|---|---|
| `pin` | Argon2id(PIN, salt) + canario | en cada operación |
| `keyring` | 32 bytes en el Secret Service | nunca |
| `tpm2` | 32 bytes sellados al SRK (`tss-esapi` 7.7) | nunca |

```bash
BIN=/data/rust/immurok-passkey/target/release/immurok-passkey
$BIN unlock provider            # proveedor, esquema y key_epoch
$BIN unlock set-keyring
$BIN unlock set-tpm2
$BIN unlock set-pin
```

Cambiar de proveedor re-cifra canario + blobs + `provider` + `key_epoch` en una transacción. Ya
**no** hace falta cerrar el navegador: un `create` en vuelo falla con `STORAGE_ERROR`
(`rekey conflict: ...`) en lugar de guardar con la clave vieja.

## Pendiente / próximos pasos
1. Probar la extensión en **Firefox** con `dist/immurok-passkey-0.2.0-firefox.zip`.
2. Publicación real en stores (`docs/fase2-publicacion-stores.md`).
3. Follow-ups abiertos: reintento automático de la extensión ante `rekey conflict`, política de
   PCR del TPM, unificar la doble forma de respuesta (compat Fase 1), UI de cambio de
   proveedor/PIN en la extensión, MFA combinado.

## Punto de partida
```bash
cd /data/rust/immurok-passkey && git checkout development && git pull
cargo test --all && cargo test --all --no-default-features && just ext-check && just ext-test
immurok-passkey unlock provider
```

## Notas operativas (E2E local)
- Extensión desempaquetada: `~/.local/share/immurok-passkey/e2e-ext`
  (ID `cobjhhpjikhhomibhgaplgdbblcjpkbl`).
- Manifiesto nativo apunta a `target/release/immurok-passkey` ⇒ recompilar con
  `cargo build --release` tras cambiar el host y reiniciar el navegador solo si cambia el binario.
- Harness: `python3 -m http.server 9001 --bind 127.0.0.1 --directory extension/test` →
  `http://localhost:9001/harness.html` (el puerto 8000 lo ocupa `passt`).
- TPM sin relogin: ACL en `/dev/tpmrm0` (`setfacl -m u:lorenzo:rw`) + regla
  `/etc/udev/rules.d/99-tpmrm-acl.rules`.
- Requisitos de compilación: con `tpm2` → `libtss2-dev libdbus-1-dev pkg-config`; sin `tpm2` →
  `libdbus-1-dev pkg-config` (`docs/unlock-providers.md#matriz-de-compilación`).
- Con `keyring` activo, la entrada `master-key:<sha256 del path, 16 hex>` del servicio
  `immurok-passkey` es el único camino de desbloqueo: bórrala y pierdes las credenciales.
