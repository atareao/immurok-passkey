# webauthn-assertion Specification

## Purpose
Define la autenticación WebAuthn: selección de credencial, verificación biométrica obligatoria, contador monotónico y firma ECDSA DER verificable por el RP.

## Requirements

### Requirement: Selección de credencial

El host SHALL buscar credenciales por `rpId` y MUST limitar la búsqueda a los IDs de `allowCredentials` cuando la lista no está vacía. Si `allowCredentials` está vacío, MUST seleccionar la credencial del `rpId` únicamente cuando exista **exactamente una**; con cero o con dos o más MUST responder `NOT_ALLOWED` sin invocar al daemon ni modificar contadores. Si la lista no está vacía pero ninguna credencial coincide, MUST responder `NOT_ALLOWED` en las mismas condiciones. Con varias coincidencias dentro de la lista, SHALL elegir la usada más recientemente.

#### Scenario: Credencial permitida

- **WHEN** existe una credencial para el `rpId` y su ID figura en `allowCredentials`
- **THEN** el host continúa con la verificación biométrica

#### Scenario: Lista allow vacía con una única credencial

- **WHEN** `allowCredentials = []` y existe exactamente una credencial para el `rpId`
- **THEN** el host la selecciona, exige UV y firma con el `userHandle` almacenado

#### Scenario: Lista allow vacía sin credenciales

- **WHEN** `allowCredentials = []` y no hay ninguna credencial para el `rpId`
- **THEN** el host responde `NOT_ALLOWED` sin invocar al daemon y sin tocar el contador

#### Scenario: Lista allow vacía con varias credenciales

- **WHEN** `allowCredentials = []` y hay dos o más credenciales para el `rpId`
- **THEN** el host responde `NOT_ALLOWED` sin invocar al daemon y sin tocar contadores

#### Scenario: Ningún ID permitido coincide

- **WHEN** `allowCredentials` contiene IDs que no existen para ese `rpId`
- **THEN** el host responde `NOT_ALLOWED` sin tocar el contador

### Requirement: Verificación biométrica obligatoria

Toda firma MUST exigir un `OK:MATCH` fresco del daemon. El host MUST NOT cachear, reutilizar ni inferir verificaciones previas.

#### Scenario: Huella correcta

- **WHEN** el daemon responde `OK:MATCH`
- **THEN** el host incrementa el contador y firma

#### Scenario: Huella incorrecta

- **WHEN** el daemon responde `OK:NO_MATCH`
- **THEN** el host responde `USER_VERIFICATION_FAILED`, no incrementa el contador y no devuelve firma

#### Scenario: Daemon caído

- **WHEN** el socket no existe o la conexión se resetea
- **THEN** el host responde `DAEMON_UNAVAILABLE` sin firmar

### Requirement: Contador monotónico

El host MUST incrementar `sign_count` de forma atómica y usar el nuevo valor en `authData` antes de firmar. Si la actualización falla o el contador alcanza `u32::MAX`, MUST abortar sin firma.

#### Scenario: Incremento atómico

- **WHEN** dos autenticaciones consecutivas tienen éxito
- **THEN** los contadores usados son 2 y 3 (el registro fijó 1)

#### Scenario: Fallo de escritura

- **WHEN** SQLite no puede actualizar el contador
- **THEN** el host responde `STORAGE_ERROR` y no emite firma

#### Scenario: Desbordamiento

- **WHEN** el contador almacenado es `u32::MAX`
- **THEN** el host responde `STORAGE_ERROR` y no emite firma

### Requirement: authData de aserción

El host MUST construir `authData` de exactamente 37 bytes: `SHA-256(rpId)` (32), `flags = 0x05` (UP + UV) y `signCount` en big-endian (4).

#### Scenario: Layout de 37 bytes

- **WHEN** se construye `authData` para un `rpId` y contador conocidos
- **THEN** la longitud es 37, el byte 32 es `0x05` y los cuatro últimos bytes son el contador big-endian

### Requirement: Firma y respuesta de autenticación

El host MUST calcular `clientDataHash = SHA-256(clientDataJSON)`, firmar `authData || clientDataHash` con P-256 y serializar la firma en ASN.1 DER. `clientDataJSON` MUST ser `{"type":"webauthn.get","challenge":"<eco literal>","origin":"<origin>","crossOrigin":false}`. La respuesta MUST incluir `credentialId`, `rawId`, `authenticatorData`, `signature`, `userHandle` y `clientDataJSON`.

#### Scenario: Firma verificable

- **WHEN** el RP verifica la firma DER con la clave pública registrada
- **THEN** la verificación es correcta sobre `authenticatorData || SHA-256(clientDataJSON)`

#### Scenario: userHandle correcto

- **WHEN** la credencial se creó para un `user.id` concreto
- **THEN** `userHandle` en la respuesta coincide byte a byte con el almacenado

#### Scenario: Reto alterado

- **WHEN** se modifica un byte del `challenge` después de firmar
- **THEN** la verificación de la firma falla
