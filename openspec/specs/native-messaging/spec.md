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
