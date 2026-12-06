# Spec Delta

## Purpose

Evita que la extensión insista con el PIN cuando el fallo es del proveedor de desbloqueo.

## ADDED Requirements

### Requirement: Errores de desbloqueo no interactivos

Cuando el host responda `UNLOCK_UNAVAILABLE`, la extensión MUST NOT abrir el PinPrompt ni
reintentar con otro PIN: MUST mostrar un aviso accionable (proveedor no disponible) y MUST
rechazar la promesa WebAuthn con `NotAllowedError`. El resto de códigos mantienen su
comportamiento actual.

#### Scenario: keyring bloqueado

- **WHEN** el host responde `UNLOCK_UNAVAILABLE` a un `get`
- **THEN** no aparece el PinPrompt, se muestra el aviso y la promesa se rechaza con
  `NotAllowedError`

#### Scenario: INVALID_PIN sigue pidiendo PIN

- **WHEN** el host responde `INVALID_PIN`
- **THEN** se mantiene el flujo actual de PinPrompt y reintento
