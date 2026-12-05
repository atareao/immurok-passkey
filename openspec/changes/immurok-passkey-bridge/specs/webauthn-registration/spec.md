# Spec Delta

## Purpose

Define el registro de nuevas credenciales WebAuthn (ES256/P-256) con attestation `none`, compatible con Relying Parties estándar.

## ADDED Requirements

### Requirement: Exclusión de credenciales existentes

Antes de cualquier verificación biométrica o generación de claves, el host MUST comprobar que ninguno de los `credential_id` de `excludeCredentials` existe para el `rpId`. Si existe alguno, MUST responder `INVALID_STATE` sin crear ni modificar datos.

#### Scenario: Credencial ya registrada

- **WHEN** `excludeCredentials` incluye un ID ya almacenado para ese `rpId`
- **THEN** el host responde `INVALID_STATE` y no invoca al daemon

#### Scenario: Exclusión de otro RP

- **WHEN** el ID excluido existe, pero asociado a un `rpId` distinto
- **THEN** el host permite el registro

### Requirement: Generación de credencial y par de claves

El host SHALL generar un `credential_id` aleatorio de exactamente 32 bytes y un par de claves ECDSA sobre NIST P-256 (COSE `alg = -7`). La clave privada MUST persistirse en PKCS#8 DER.

#### Scenario: Identificador y clave nuevos

- **WHEN** el registro se autoriza
- **THEN** el `credential_id` tiene 32 bytes y la clave pública es un punto P-256 válido

#### Scenario: Clave privada recuperable

- **WHEN** se relee la clave privada de SQLite
- **THEN** se puede reconstruir el `SigningKey` desde PKCS#8 DER y coincide con la clave pública registrada

### Requirement: authData de atestación

El host MUST construir `authData` con `rpIdHash = SHA-256(rpId)`, `flags = 0x45` (UP + UV + AT), `signCount = 1` en big-endian, AAGUID de 16 bytes a cero, longitud de credencial `0x0020`, el `credential_id` y el `COSE_Key` serializado en CBOR.

#### Scenario: Layout binario correcto

- **WHEN** se construye `authData` para un `rpId` conocido
- **THEN** los primeros 32 bytes son el SHA-256 del `rpId`, el byte 32 es `0x45`, los bytes 33–36 son `00 00 00 01` y el AAGUID son 16 ceros

#### Scenario: Longitud declarada de credencial

- **WHEN** se inspeccionan los bytes posteriores al AAGUID
- **THEN** los dos bytes de longitud valen `0x00 0x20` y coinciden con los 32 bytes del `credential_id`

### Requirement: attestationObject y clientDataJSON de registro

El host MUST serializar un `attestationObject` CBOR con `fmt = "none"`, `attStmt = {}` y `authData` como byte string. MUST construir `clientDataJSON` como `{"type":"webauthn.create","challenge":"<eco literal>","origin":"<origin>","crossOrigin":false}`, sin espacios adicionales y con el reto byte a byte idéntico al recibido.

#### Scenario: Attestation decodificable

- **WHEN** el RP decodifica `attestationObject`
- **THEN** obtiene `fmt = "none"`, un `attStmt` vacío y un `authData` idéntico al enviado

#### Scenario: Eco exacto del challenge

- **WHEN** el RP compara el `challenge` de `clientDataJSON` con el enviado
- **THEN** ambas cadenas son idénticas, incluido el padding omitido de base64url

### Requirement: Verificación de usuario en registro

Si `require_uv_on_register = true`, el host MUST obtener un `OK:MATCH` fresco del daemon antes de generar o persistir la credencial. Si no hay match, el dispositivo no está disponible o se agota el timeout, MUST devolver respectivamente `USER_VERIFICATION_FAILED`, `DAEMON_UNAVAILABLE` o `VERIFY_TIMEOUT` y no dejar rastro en SQLite.

#### Scenario: Huella correcta

- **WHEN** el daemon responde `OK:MATCH`
- **THEN** se crea y persiste la credencial

#### Scenario: Huella incorrecta

- **WHEN** el daemon responde `OK:NO_MATCH`
- **THEN** el host responde `USER_VERIFICATION_FAILED` y la tabla de credenciales no cambia

#### Scenario: UV desactivada

- **WHEN** `require_uv_on_register = false`
- **THEN** el host no contacta con el daemon y registra la credencial

### Requirement: Respuesta de registro

La respuesta MUST incluir `credentialId` y `rawId` en base64url, `type: "public-key"`, `clientDataJSON`, `attestationObject`, `publicKey` en SPKI DER y `publicKeyAlgorithm = -7`.

#### Scenario: Consumidor WebAuthn

- **WHEN** la extensión recibe la respuesta correcta
- **THEN** puede construir una credencial con `rawId`, `response.clientDataJSON`, `response.attestationObject`, `getPublicKey()` y `getPublicKeyAlgorithm()`
