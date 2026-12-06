# Spec Delta

## Purpose

Añade a la extensión MV3 (Fase 2) el flujo usernameless con credenciales residentes: UI de PIN y selección en Shadow DOM, escudo de eventos para que el PIN no salga del mundo ISOLATED, PIN-retry en las rutas clásicas, compatibilidad Firefox con API de promesas y empaquetado para Chrome Web Store / AMO.

## ADDED Requirements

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
