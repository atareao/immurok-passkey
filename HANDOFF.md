# Handoff — immurok-passkey — 2026-12-10

## Estado actual

**Fix del ID de extensión mergeado en `development`; sincronización a `main` pendiente de CI.**

| Issue/PR | Estado | Resumen |
|----------|--------|---------|
| #19 | ✅ MERGED | Fija el ID de la extensión con `key` + log de rechazo de origen (merge 06:18) |
| #20 | 🟡 OPEN | Sincroniza `main` con `development` (`development → main`) — CI en curso |

Issues previos (`#1`, `#3`, `#6`, `#9`, `#10`, `#14`) cerrados y en `main`.

## Retomar AQUÍ

```bash
git checkout development && git pull --ff-only origin development

# 1) Comprobar CI del PR #20 y mergearlo
gh pr checks 20
gh pr merge 20 --merge          # cuando rust y rust-no-default-features pasen

# 2) Sincronizar main local
git checkout main && git pull --ff-only origin main
```

Solo queda **mergear el PR #20** cuando pase el CI (extension ✅; rust y
rust-no-default-features ⏳, ~7 min). No hay cambios de código pendientes:
`feature/fix-extension-id-pin` ya está dentro de `development`.

## Verificación rápida

```bash
cd /data/rust/immurok-passkey
cargo test --all && cargo test --all --no-default-features && just ext-check && just ext-test
cargo fmt --all --check && cargo clippy --all-targets -- -D warnings
```

## Contexto del fix #19

- El ID de una extensión desempaquetada se deriva de su **ruta**. Recargarla desde
  otra carpeta cambiaba el ID y el manifiesto Native Messaging la rechazaba → el
  puente "no se detectaba".
- El campo `key` del manifest fija el ID a **`lfhdmodkilbeaflbeknkkgcjneenllhk`**
  con independencia de la ruta.
- `src/config.rs` registra a `warn` el `received` y el `allowed` cuando se rechaza
  un origen de extensión (diagnóstico inmediato).
- Tras el fix hay que **recargar la extensión** en `brave://extensions` una vez
  para que adopte el ID fijo.

## Próximos pasos sugeridos

1. **Recargar la extensión** en Brave Origin/MV3 para adoptar el ID `lfhd…`.
2. **Publicación en stores**: workflow CI para Chrome Web Store y Firefox AMO
   (PR #18). Queda ejecutarlo manualmente.
3. Follow-ups: reintento ante `rekey conflict`; política de PCR del TPM; UI de
   cambio de proveedor/PIN; MFA combinado.

## Notas operativas

- Extensión desempaquetada: `~/.local/share/immurok-passkey/e2e-ext`
  (ID fijo `lfhdmodkilbeaflbeknkkgcjneenllhk`).
- Manifiestos Native Messaging con los IDs antiguos incluidos durante la
  transición; tras recargar basta el ID fijo.
- Harness: `python3 -m http.server 9001 --bind 127.0.0.1 --directory extension/test`
  → `http://localhost:9001/harness.html`.
- TPM sin relogin: ACL en `/dev/tpmrm0` + regla udev.
