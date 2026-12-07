# Handoff — immurok-passkey — 2026-12-07

## Estado actual

**Todos los issues cerrados. Repositorio limpio.**

| Issue | Estado | Resumen |
|-------|--------|---------|
| #1 | ✅ CLOSED | Puente WebAuthn/Passkey (Rust + MV3 extension) |
| #3 | ✅ CLOSED | Fase 2: cifrado en reposo y credenciales residentes |
| #6 | ✅ CLOSED | CLI de PIN (migrate / rotate / status) |
| #9 | ✅ CLOSED | Proveedores de desbloqueo (keyring + TPM2) |
| #10 | ✅ CLOSED | Follow-ups Fase 4 (tpm2 opcional + epoch guard) |
| #14 | ✅ CLOSED | Fix test flaky stale epoch |

## Rama activa

```bash
git checkout main && git pull
```

Todo fusionado en `main` (y sincronizado con `development`).

## Verificación rápida

```bash
cd /data/rust/immurok-passkey
cargo test --all && cargo test --all --no-default-features && just ext-check && just ext-test
cargo fmt --all --check && cargo clippy --all-targets -- -D warnings
```

## Próximos pasos sugeridos

1. **Publicación en stores**: workflow CI para Chrome Web Store y Firefox AMO ya existe (PR #18). Queda ejecutarlo manualmente.
2. **Follow-ups documentados en HANDOFF anterior**:

- Reintento automático ante `rekey conflict`.
- Política de PCR del TPM.
- UI de cambio de proveedor/PIN en la extensión.
- MFA combinado.

## Notas operativas

- Extensión desempaquetada: `~/.local/share/immurok-passkey/e2e-ext` (ID `cobjhhpjikhhomibhgaplgdbblcjpkbl`).
- Harness: `python3 -m http.server 9001 --bind 127.0.0.1 --directory extension/test` → `http://localhost:9001/harness.html`.
- TPM sin relogin: ACL en `/dev/tpmrm0` + regla udev.
