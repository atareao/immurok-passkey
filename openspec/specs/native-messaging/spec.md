# native-messaging Specification

## Purpose
Define el transporte entre el navegador y el host nativo: framing binario, límites de tamaño, ciclo de vida del proceso y validación de la petición.

## Requirements

### Requirement: Framing de Native Messaging

El host SHALL leer y escribir mensajes con un prefijo de 4 bytes en orden nativo (`u32::from_ne_bytes` al leer, `to_ne_bytes` al escribir) seguido de un payload JSON UTF-8. El host MUST rechazar payloads de 0 bytes y de más de 1 048 576 bytes.

#### Scenario: Round-trip de un mensaje válido

- **WHEN** el navegador envía un frame con longitud correcta y un JSON válido
- **THEN** el host procesa la petición y emite exactamente un frame cuya longitud coincide con el JSON de respuesta

#### Scenario: Payload sobredimensionado

- **WHEN** el prefijo declara 1 048 577 bytes
- **THEN** el host rechaza el mensaje con `INVALID_REQUEST` sin reservar memoria para el payload declarado y sin escribir datos ajenos al protocolo en stdout

#### Scenario: Payload vacío

- **WHEN** el prefijo declara 0 bytes
- **THEN** el host responde `INVALID_REQUEST` y no interpreta el frame como JSON

#### Scenario: Frame truncado

- **WHEN** stdin termina antes de completar la longitud declarada
- **THEN** el host termina con código 0, sin panic, y registra el incidente en stderr

### Requirement: stdout reservado al protocolo

El host MUST NOT escribir logs, ayuda ni diagnósticos en stdout. Todo diagnóstico MUST ir a stderr o a un fichero mediante `tracing`.

#### Scenario: Logs activos en modo host

- **WHEN** el host procesa una petición con `RUST_LOG=debug`
- **THEN** stdout contiene únicamente frames `u32 + JSON` válidos y stderr contiene los logs

### Requirement: Validación de la petición

El host SHALL validar el esquema del mensaje antes de ejecutar cualquier operación. MUST devolver `INVALID_REQUEST` cuando el JSON sea inválido o falte un campo obligatorio, y `UNSUPPORTED_ACTION` cuando `action` no sea `create` ni `get`. Si el `id` es legible, MUST incluirlo en la respuesta de error.

#### Scenario: JSON malformado

- **WHEN** el payload no es JSON válido
- **THEN** el host responde `INVALID_REQUEST` con `id` nulo

#### Scenario: Acción desconocida

- **WHEN** el mensaje contiene `action: "deleteAll"`
- **THEN** el host responde `UNSUPPORTED_ACTION` con el mismo `id` recibido

#### Scenario: Campo obligatorio ausente

- **WHEN** una petición `create` no incluye `challenge`
- **THEN** el host responde `INVALID_REQUEST` y no genera ni persiste ninguna clave

### Requirement: Ciclo de vida e invocación del navegador

El host SHALL procesar peticiones en bucle hasta EOF y salir con código 0. MUST tolerar los argumentos posicionales que añade el navegador. Si `allowed_extension_origins` no está vacío, MUST verificar el origen de Chrome o el ID de Firefox recibido y responder `ORIGIN_NOT_ALLOWED` cuando no coincida.

#### Scenario: Chrome pasa el origen de la extensión

- **WHEN** el host se invoca con `chrome-extension://<id>/` y la allowlist contiene ese origen
- **THEN** el host procesa las peticiones con normalidad

#### Scenario: Origen de extensión no autorizado

- **WHEN** el argumento del navegador no figura en `allowed_extension_origins`
- **THEN** el host responde `ORIGIN_NOT_ALLOWED` y no ejecuta la operación

#### Scenario: Cierre de stdin

- **WHEN** el navegador cierra stdin
- **THEN** el host termina el bucle y sale con código 0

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

### Requirement: Resolución de sesión según el proveedor

El host MUST resolver la clave maestra según `storage_config.provider`: con `pin` MUST exigir
`pin` en la petición (`INVALID_PIN` si falta o no valida); con `keyring` o `tpm2` MUST ignorar el
campo `pin` si llega y MUST NOT pedirlo. Si el material del proveedor no está disponible MUST
responder `UNLOCK_UNAVAILABLE`. MUST NOT existir ningún camino que descifre sin clave ni que
degrade a texto claro.

#### Scenario: create sin PIN con keyring

- **WHEN** llega `create` sin `pin` y el proveedor es `keyring`
- **THEN** la credencial se crea y se persiste cifrada con la clave del keyring

#### Scenario: get con PIN en un almacén keyring

- **WHEN** llega `get` con un `pin` cualquiera y el proveedor es `keyring`
- **THEN** el PIN se ignora y la operación se resuelve con la clave del keyring

#### Scenario: TPM sin acceso

- **WHEN** el proveedor es `tpm2` y el TPM no responde
- **THEN** la respuesta es `UNLOCK_UNAVAILABLE` y no se filtran datos de credenciales

### Requirement: Sesión ligada a la generación de la clave

`resolve_session` MUST devolver, junto con la clave maestra, el `key_epoch` leído en ese momento
y el proveedor resuelto. Toda petición que escriba en el almacén (`create`) MUST propagar ese
epoch hasta la inserción, que lo verificará dentro de su transacción.

Si la inserción detecta que el epoch cambió, el host MUST responder `STORAGE_ERROR` con un
mensaje que empiece por `rekey conflict`, MUST NOT reintentar por su cuenta, MUST NOT devolver
datos de credenciales y MUST dejar el almacén intacto y desbloqueable con el proveedor nuevo.

#### Scenario: create en vuelo durante un rekey

- **WHEN** un `create` resuelve la sesión con epoch N, se ejecuta `rekey` (epoch N+1) y después
  llega el `INSERT` de ese `create`
- **THEN** el host responde `STORAGE_ERROR` con mensaje `rekey conflict: ...`, la credencial no
  se persiste y el almacén se sigue abriendo con la clave nueva

#### Scenario: sesión resuelta después del rekey

- **WHEN** el `create` resuelve la sesión después de que el `rekey` haya hecho commit
- **THEN** usa el epoch nuevo y la credencial se persiste cifrada con la clave vigente

### Requirement: Proveedor TPM2 no compilado

Si el host se compiló sin la feature `tpm2` y el proveedor activo es `tpm2`, `resolve_session`
MUST responder `UNLOCK_UNAVAILABLE` con el mensaje `built without tpm2 support` y MUST NOT
intentar cargar la biblioteca TPM.

#### Scenario: get con proveedor tpm2 en build sin feature

- **WHEN** llega un `get` y el binario se compiló con `--no-default-features`
- **THEN** la respuesta es `UNLOCK_UNAVAILABLE` con `built without tpm2 support` y no se filtra
  ningún dato del almacén
