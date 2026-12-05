# PLAN-001 — Puente WebAuthn/Passkey immurok

Issue: [#1](https://github.com/atareao/immurok-passkey/issues/1)
Change OpenSpec: `immurok-passkey-bridge`

## Hitos

- [x] M0 Bootstrap del crate (lib+bin, dependencias, justfile, CI)
- [x] M1 Configuración y política de origen
- [x] M2 Native Messaging (framing + bucle host)
- [x] M3 Cliente del daemon immurok (`FP:VERIFY` sobre `pam.sock`)
- [x] M4 Cripto WebAuthn (COSE, authData, CBOR `none`, firma DER)
- [x] M5 SQLite y flujos create/get
- [x] M6 CLI `install`, `list`, `revoke`
- [ ] M7 Extensión MV3, documentación y E2E manual con Pocket ID

## Referencias

- Plan canónico: `PLAN.md`
- Documentación: `docs/webauthn-bridge.md`
- Tareas TDD: `openspec/changes/immurok-passkey-bridge/tasks.md`
- Diseño: `openspec/changes/immurok-passkey-bridge/design.md`
