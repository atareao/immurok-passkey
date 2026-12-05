# PLAN-001 — Puente WebAuthn/Passkey immurok

- **Issue:** [atareao/immurok-passkey#1](https://github.com/atareao/immurok-passkey/issues/1)
- **Plan canónico:** [`../PLAN.md`](../PLAN.md)
- **Change OpenSpec:** `openspec/changes/immurok-passkey-bridge/`
- **Rama:** `feature/001-webauthn-bridge`
- **Estado:** propuesto — pendiente de aprobación

## Hitos

- [ ] M0 Bootstrap del crate (lib+bin, dependencias, justfile, CI)
- [ ] M1 Configuración y política de origen
- [ ] M2 Native Messaging (framing + bucle host)
- [ ] M3 Cliente del daemon immurok (`FP:VERIFY` sobre `pam.sock`)
- [ ] M4 Cripto WebAuthn (COSE, authData, CBOR `none`, firma DER)
- [ ] M5 SQLite y flujos create/get
- [ ] M6 CLI `install`, `list`, `revoke`
- [ ] M7 Extensión MV3, documentación y E2E manual con Pocket ID

## Referencias

- Especificación técnica aportada por el usuario (2026-12-05).
- Protocolo real verificado en `github.com/immurok/app-linux-rs`.
