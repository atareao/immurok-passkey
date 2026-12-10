# Handoff — immurok-passkey — 2026-12-10

## Estado actual

**PR abierto pendiente de merge.**

| Issue/PR | Estado | Resumen |
|----------|--------|---------|
| #19 | 🟡 OPEN | Fija el ID de la extensión con `key` + log de rechazo de origen |

Issues previos (`#1`, `#3`, `#6`, `#9`, `#10`, `#14`) cerrados y en `main`.

## Rama activa

```bash
git checkout feature/fix-extension-id-pin
gh pr view 19 --web
```

Al mergear: `git checkout development && git pull`, luego sincronizar `main`.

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
