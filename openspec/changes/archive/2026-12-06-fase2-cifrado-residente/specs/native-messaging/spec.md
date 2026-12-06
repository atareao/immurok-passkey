# Spec Delta

## Purpose
Protocolo JSON `{ id, action, origin, ... }` para comunicación entre extensión y host nativo, asegurando que la clave privada nunca salga del host.

## ADDED Requirements

### Requirement: Definición de tipos de puente
Los tipos `BridgeRequest` y `BridgeResponse` MUST definirse en `src/webauthn/types.rs` con los campos `id`, `action` (`Create`, `Get`, `Discoverable`), `origin`, `rp`, `user`, `challenge`, `pin`, `credential_id`, `authenticator_data`, `signature`, `user_handle`, `credentials` y `total_count`.

#### Scenario: Petición de descubrimiento
- **WHEN** la extensión solicita `discoverable`
- **THEN** la petición incluye `action: Discoverable` y `pin: Option<String>`

### Requirement: `get` extendido para usernameless
Cuando `get` llega con `allow_credentials` vacío Y hay varias credenciales para el `rp_id`, el host MUST responder `{ ok:false, error:{ code:"SELECTION_REQUIRED" } }` si no se proporciona `credential_id` y `pin`. Si se proporcionan, el host MUST descifrar, firmar y devolver `signature`/`authenticator_data`/`user_handle` sin la clave privada.

#### Scenario: Selección resuelta
- **WHEN** `get` llega con `allow_credentials:[]` + `credential_id` (seleccionado) + `pin` correcto
- **THEN** el host responde `ok:true` con `signature`, `authenticator_data`, `user_handle`

#### Scenario: Falta selección
- **WHEN** `get` llega con `allow_credentials:[]` sin `credential_id`
- **THEN** el host responde `{ok:false, error:{ code:"SELECTION_REQUIRED" }}`

### Requirement: Variante de error InvalidPin
El error `InvalidPin` MUST mapearse a `code:"INVALID_PIN"` en la respuesta `BridgeResponse` y no debe filtrar metadatos.

#### Scenario: PIN incorrecto
- **WHEN** el host recibe `discoverable` con `pin` incorrecto
- **THEN** responde `{ok:false, error:{code:"INVALID_PIN"}}`

### Requirement: Registro con residentKey
La credencial MUST guardarse con `discoverable = true` si `create` incluye `residentKey:"preferred"` o `"required"`. La respuesta al cliente MUST indicar residencia mediante `credProps: { rk: true }` (NO bits RFU del `authData`).

#### Scenario: Registro residente
- **WHEN** `create` con `residentKey:"preferred"`
- **THEN** la credencial se guarda con `discoverable = true` y la respuesta incluye `credProps: { rk: true }`

### Requirement: Protocolo de comunicación
Las peticiones MUST usar el formato JSON `{ id, action, origin, ... }` y el framing nativo en `src/ipc/native_msg.rs`. La clave privada MUST permanecer en el host Rust.

#### Scenario: Petición de descubrimiento
- **WHEN** se solicita `discoverable`
- **THEN** la petición incluye `action: Discoverable` y `pin: Option<String>`