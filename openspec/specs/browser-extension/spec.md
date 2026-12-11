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

Ante `ok: false`, el hook MUST invocar inmediatamente el método original con las opciones
originales, **incluido** el código `INVALID_STATE`, de modo que el navegador muestre su selector y
otro proveedor pueda registrar una passkey de respaldo. El fallback MUST NOT reenviar la petición al
puente (immurok ya declinó y no ha persistido nada), con lo que no se crean credenciales duplicadas
de immurok. El resto de códigos mantienen el mismo comportamiento.

#### Scenario: Huella fallida

- **WHEN** el host devuelve `USER_VERIFICATION_FAILED`
- **THEN** la página recibe el resultado del autenticador nativo del navegador

#### Scenario: Credencial duplicada

- **WHEN** el host devuelve `INVALID_STATE` a un `create`
- **THEN** el hook invoca el método original (selector nativo) sin reenviar la petición al puente
- **AND** la promesa resuelve con el resultado del autenticador que el usuario elija (p. ej. una passkey de respaldo)

#### Scenario: Sin bucle al puente

- **WHEN** el fallback de `INVALID_STATE` invoca el método original
- **THEN** no se emite una segunda petición al host nativo para la misma `options`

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

### Requirement: Detección de autenticación usernameless y mediación conditional

`inject.js` (mundo MAIN) MUST detectar una llamada `navigator.credentials.get` con `publicKey.allowCredentials` vacío o ausente, o con `mediation === "conditional"`, y MUST iniciar el flujo `discoverable` en lugar del `get` clásico. MUST conservar el comportamiento de Fase 1 cuando `allowCredentials` esté poblado.

#### Scenario: allowCredentials vacío
- **WHEN** la página llama `get({ publicKey: { allowCredentials: [] } })`
- **THEN** el hook emite la acción `discoverable` con el `rpId` de la página

#### Scenario: mediación conditional
- **WHEN** la página usa `mediation: "conditional"` sin `allowCredentials`
- **THEN** el hook inicia el flujo usernameless

#### Scenario: flujo clásico intacto
- **WHEN** `allowCredentials` trae descriptores
- **THEN** el hook emite `get` clásico sin `discoverable`

### Requirement: Prompt de PIN aislado en el mundo ISOLATED

`content.js` (mundo ISOLATED) MUST presentar un `PinPrompt` en un Shadow DOM `mode: "closed"` con `input[type="password"]`. MUST validar localmente que el PIN tiene al menos 4 dígitos antes de consultar al host. El PIN MUST viajar únicamente por `chrome.runtime.sendMessage`/`browser.runtime.sendMessage` hacia el background y MUST NOT aparecer en ningún `window.postMessage`.

#### Scenario: PIN corto
- **WHEN** el usuario introduce 3 dígitos y confirma
- **THEN** se muestra "El PIN debe tener al menos 4 dígitos" sin llamar al host

#### Scenario: PIN fuera de MAIN
- **WHEN** el flujo usernameless recoge el PIN
- **THEN** ninguna petición `postMessage` del hook contiene el PIN

### Requirement: Escudo de eventos del PIN

La UI MUST evitar que eventos portadores de datos del PIN (`keydown`, `keypress`, `beforeinput`, `input`, `composition*`, `keyup`) originados en el Shadow DOM alcancen `window`/`document`/`html`/`body`, ejecutando el manejador de teclas de la vista activa exactamente una vez y cortando la propagación (`stopPropagation` + `stopImmediatePropagation`) sin `preventDefault`. El listener de captura MUST registrarse en `document_start` para ganar a keyloggers de la página.

#### Scenario: keylogger de página
- **WHEN** la página registra listeners de teclado en `window`/`document`/`body`
- **THEN** el tecleo del PIN no produce ningún evento observable en esos listeners

#### Scenario: Enter dispara una sola vez
- **WHEN** el usuario pulsa Enter en el input del PIN
- **THEN** el intento se ejecuta una única vez (sin doble manejo)

### Requirement: Selector de credencial residente (discoverable)

`content.js` MUST mostrar un `CredentialPicker` (Shadow DOM) con las credenciales residentes devueltas por el host (`credentialId`, `rpId`, `userHandle`, `userName`, `userDisplayName`, `lastUsedAt`), accesible con `role="listbox"`/`role="option"`, `aria-selected`, navegación ↑/↓/Enter/Esc y foco atrapado. En el flujo discoverable MUST mostrarse siempre, aunque haya una sola credencial. Si la lista está vacía MUST mostrar un mensaje y permitir cancelar.

#### Scenario: selección por teclado
- **WHEN** el picker tiene 3 credenciales y el usuario pulsa ↓↓ y Enter
- **THEN** se elige la segunda y se solicita `get` con su `credentialId`

#### Scenario: lista vacía
- **WHEN** el host devuelve `credentials: []`
- **THEN** se muestra "No se encontraron credenciales para este sitio" y solo "Cancelar"

#### Scenario: accesibilidad
- **WHEN** el picker se renderiza
- **THEN** el contenedor tiene `role="listbox"` y cada entrada `role="option"` con `aria-selected`

### Requirement: PIN-retry en create/get clásicos

Si el host responde `INVALID_PIN` a un `create` o `get` clásico (BD cifrada sin PIN), `content.js` MUST mostrar el `PinPrompt` y MUST reenviar la MISMA petición añadiendo `pin`. Si el host responde OK sin PIN (BD v1), MUST NOT pedir PIN. Tras un `INVALID_PIN` en el `get` firmante, MUST reabrir un `PinPrompt` nuevo (no reutilizar vistas destruidas) y, al tercer fallo, MUST cancelar con código `INVALID_PIN`.

#### Scenario: create en BD cifrada
- **WHEN** `create` devuelve `INVALID_PIN`
- **THEN** se pide PIN y se reenvía `create` con `pin`

#### Scenario: reintento tras selección
- **WHEN** el `get` con `credentialId` devuelve `INVALID_PIN`
- **THEN** se reabre el PinPrompt y se puede reintentar; al 3.er fallo se cancela con `INVALID_PIN`

### Requirement: Mapeo de authenticatorSelection al host

`inject.js` MUST propagar `authenticatorSelection.residentKey` y `authenticatorSelection.requireResidentKey` (y `userVerification` si aplica) desde las opciones WebAuthn de `create` hacia el request plano que viaja al host, de modo que el host persista `discoverable` correctamente.

#### Scenario: residentKey required
- **WHEN** el RP pasa `authenticatorSelection: { residentKey: "required" }`
- **THEN** el request al host incluye `residentKey: "required"`

### Requirement: Validación de entrada y vinculación rpId-origin

`content.js` MUST validar tipos y cotas de `rpId`, `origin`, `challenge` (base64url ≤ 1024), `allowCredentials`/`excludeCredentials` (arrays de `{type:"public-key", id:string}`) y `rp`/`user` antes de reenviar; si no cumplen MUST responder `INVALID_REQUEST` sin reenviar. MUST rechazar un `rpId` que no sea igual ni sufijo registrable de `location.hostname`. El host sigue siendo la autoridad final de la vinculación origin↔rpId.

#### Scenario: payload mal formado
- **WHEN** `challenge` no es string o excede la cota
- **THEN** se responde `INVALID_REQUEST` y no se reenvía al host

#### Scenario: rpId ajeno
- **WHEN** la página envía un `rpId` que no es sufijo registrable de su hostname
- **THEN** se responde `INVALID_REQUEST`

### Requirement: Compatibilidad Firefox con API de promesas

`content.js` y `background.js` MUST usar la API de promesas cuando exista `browser.runtime.sendMessage`/`sendNativeMessage` (Firefox) y la variante con callback solo con `chrome.*`. Un rechazo MUST traducirse a `HOST_UNAVAILABLE`. `background.js` MUST validar el tipo/longitud de `pin` y `credentialId` antes de reenviar al host.

#### Scenario: Firefox promesas
- **WHEN** el runtime implementa `browser.*` basado en promesas
- **THEN** la respuesta llega sin depender de un callback

#### Scenario: rechazo del host
- **WHEN** `sendNativeMessage` rechaza
- **THEN** se responde `HOST_UNAVAILABLE`

### Requirement: Empaquetado y publicación en stores

El manifiesto MUST ser MV3 con permisos mínimos (solo los usados), iconos 16/32/48/128, `browser_specific_settings` para AMO y background dual (service_worker para Chrome, scripts para Firefox). El empaquetado MUST ser reproducible y excluir tests/scripts del runtime, generando artefactos para Chrome Web Store y AMO. La versión de la extensión MUST coordinarse con la del crate.

#### Scenario: zip reproducible
- **WHEN** se ejecuta el empaquetado dos veces con la misma versión
- **THEN** el SHA-256 del zip es idéntico y contiene solo ficheros de runtime

#### Scenario: permisos mínimos
- **WHEN** se valida el manifiesto
- **THEN** no hay permisos no usados ni claves obsoletas (browser_action, page_action, background_page…)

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
