# browser-extension Specification

## Purpose
Define la extensión Manifest V3 que intercepta WebAuthn en la página, media hacia el host nativo y reconstruye la credencial para el Relying Party, con fallback transparente.

## Requirements

### Requirement: Interceptación limitada a publicKey

`inject.js` MUST ejecutarse en el mundo MAIN y MUST conservar las referencias originales de `navigator.credentials.create` y `navigator.credentials.get`. SHALL interceptar únicamente cuando la opción `publicKey` esté presente y MUST delegar el resto de llamadas sin cambios.

#### Scenario: Llamada WebAuthn

- **WHEN** la página invoca `navigator.credentials.create({ publicKey })`
- **THEN** el hook serializa la petición y la envía al puente

#### Scenario: Llamada no WebAuthn

- **WHEN** la página invoca `navigator.credentials.create({ password })`
- **THEN** se ejecuta el método original sin intervención

### Requirement: Reenganche frente a terceros

Otro script del mundo MAIN (p. ej. Bitwarden) puede sustituir / después de  mediante asignación directa. El hook SHALL reinstalarse cuando detecte que ya no es el vigente, en ,  de 0/250/2000 ms,  y . En cada reinstalación MUST capturar como fallback la implementación presente en ese momento (puede ser el wrapper de otra extensión) y MUST ser idempotente (sin apilar wrappers propios ni duplicar envíos). MUST NOT definir las propiedades como no escribibles ni romper a otras extensiones.

#### Scenario: Override tardío

- **WHEN** otra extensión reemplaza  después de instalarse el hook
- **THEN** el reenganche recupera el hook y la petición vuelve a llegar al host nativo

#### Scenario: Fallback encadenado

- **WHEN** el host devuelve un error después del reenganche
- **THEN** se invoca la implementación capturada en ese ciclo (la de la otra extensión) sin duplicar credenciales

### Requirement: Serialización y contexto

El hook MUST convertir `ArrayBuffer` y vistas tipadas a base64url sin padding, incluyendo `challenge`, `user.id`, `excludeCredentials[].id` y `allowCredentials[].id`. MUST enviar `origin = location.origin` y `rpId = options.publicKey.rp.id` o, si falta, el host de la ubicación. MUST asignar un `id` único a cada petición.

#### Scenario: Buffers de entrada

- **WHEN** el RP envía `challenge` como `Uint8Array`
- **THEN** el host recibe una cadena base64url equivalente byte a byte

#### Scenario: RP ID implícito

- **WHEN** la opción no incluye `rp.id`
- **THEN** el hook envía el hostname de la página como `rpId`

### Requirement: Puente entre mundos

`content.js` MUST validar `event.source === window`, `event.origin === location.origin` y `event.data.source === "immurok-page"`. MUST reenviar solo el payload esperado al background y MUST devolver la respuesta al mundo MAIN con `source: "immurok-ext"`. El hook MUST descartar respuestas con `id` distinto y MUST aplicar un timeout de 60 s.

#### Scenario: Mensaje ajeno

- **WHEN** la página emite un `postMessage` que no cumple el formato
- **THEN** el content script lo ignora

#### Scenario: Respuesta cruzada

- **WHEN** llega una respuesta con un `id` que no corresponde a la petición pendiente
- **THEN** el hook la descarta

#### Scenario: Silencio del host

- **WHEN** no llega respuesta en 60 s
- **THEN** el hook aplica fallback al método original

### Requirement: Reconstrucción de PublicKeyCredential

Cuando la respuesta es correcta, el hook MUST construir un objeto con `Object.create(PublicKeyCredential.prototype)` y definir `id`, `rawId`, `type`, `authenticatorAttachment`, `response`, `getClientExtensionResults()` y `toJSON()`. Para registro, `response` MUST exponer `clientDataJSON`, `attestationObject`, `getPublicKey()`, `getPublicKeyAlgorithm()` y `getTransports()`; para autenticación, `clientDataJSON`, `authenticatorData`, `signature` y `userHandle`.

#### Scenario: Credencial de registro

- **WHEN** el host devuelve `ok: true` para `create`
- **THEN** la página recibe un objeto que responde a `rawId`, `response.attestationObject` y `getPublicKey()`

#### Scenario: Credencial de autenticación

- **WHEN** el host devuelve `ok: true` para `get`
- **THEN** la página recibe `response.signature` y `response.userHandle` como `ArrayBuffer`

### Requirement: Fallback transparente

Ante `ok: false`, el hook MUST invocar inmediatamente el método original con las opciones originales, excepto cuando el código sea `INVALID_STATE`, que MUST propagarse como `DOMException` con nombre `InvalidStateError` para impedir registros duplicados.

#### Scenario: Huella fallida

- **WHEN** el host devuelve `USER_VERIFICATION_FAILED`
- **THEN** la página recibe el resultado del autenticador nativo del navegador

#### Scenario: Credencial duplicada

- **WHEN** el host devuelve `INVALID_STATE`
- **THEN** la promesa se rechaza con `InvalidStateError` y no se llama al autenticador nativo

### Requirement: Background y manifest

`background.js` MUST llamar a `chrome.runtime.sendNativeMessage("es.atareao.immurok.passkey", request)` y MUST mapear `chrome.runtime.lastError` a `HOST_UNAVAILABLE`. El manifest MUST ser MV3, declarar `nativeMessaging`, incluir `background.service_worker` y `background.scripts`, y registrar `inject.js` en `world: "MAIN"` y `content.js` en `world: "ISOLATED"` para `https://*/*` y `http://localhost/*`.

#### Scenario: Host no instalado

- **WHEN** `sendNativeMessage` falla con `lastError`
- **THEN** el background responde `{ ok: false, error: { code: "HOST_UNAVAILABLE" } }` y la página usa el fallback

#### Scenario: Carga en Firefox

- **WHEN** la extensión se carga en Firefox ≥128
- **THEN** el event page de `background.scripts` arranca y los content scripts de ambos mundos se inyectan

### Requirement: Aislamiento de privilegios

La página MUST NOT poder solicitar operaciones distintas de `create` y `get`, ni modificar el `origin` que valida el host. El host MUST validar origen, RP y allowlist con independencia de lo que afirme la extensión.

#### Scenario: Página maliciosa

- **WHEN** una página intenta invocar el puente con un `origin` falsificado
- **THEN** el host rechaza la petición con `ORIGIN_NOT_ALLOWED`
