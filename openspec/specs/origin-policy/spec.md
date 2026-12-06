# origin-policy Specification

## Purpose
Establece qué orígenes y Relying Parties pueden usar el puente, y garantiza que la página no pueda suplantar un dominio distinto del configurado.

## Requirements

### Requirement: Allowlist de Relying Parties

El host SHALL aceptar únicamente peticiones cuyo `rpId` figure en `allowed_rp_ids`. La comparación MUST ser exacta y sensible a mayúsculas. Una lista vacía MUST rechazar todas las peticiones con `ORIGIN_NOT_ALLOWED` (fail-closed).

#### Scenario: RP permitido

- **WHEN** `rpId = "auth.tudominio.es"` y esa entrada está en `allowed_rp_ids`
- **THEN** el host continúa con la validación de origen

#### Scenario: Lista vacía

- **WHEN** `allowed_rp_ids = []`
- **THEN** toda petición se rechaza con `ORIGIN_NOT_ALLOWED` antes de tocar el daemon o SQLite

#### Scenario: RP no listado

- **WHEN** `rpId = "evil.example"` no figura en la allowlist
- **THEN** el host responde `ORIGIN_NOT_ALLOWED`

### Requirement: Vinculación estricta entre origin y rpId

El host MUST comprobar que el origen de la petición es `https://<rpId>` con puerto por defecto, sin userinfo. Como excepción de desarrollo, SHALL aceptar `http://localhost`, `http://127.0.0.1` o `http://[::1]` cuando el `rpId` sea el mismo host local. Cualquier otro esquema, host o puerto MUST rechazarse con `ORIGIN_NOT_ALLOWED`.

#### Scenario: HTTPS exacto

- **WHEN** `origin = "https://auth.tudominio.es"` y `rpId = "auth.tudominio.es"`
- **THEN** la validación es correcta

#### Scenario: Subdominio no coincidente

- **WHEN** `origin = "https://login.auth.tudominio.es"` y `rpId = "auth.tudominio.es"`
- **THEN** el host responde `ORIGIN_NOT_ALLOWED`

#### Scenario: HTTP remoto

- **WHEN** `origin = "http://auth.tudominio.es"` y el host no es local
- **THEN** el host responde `ORIGIN_NOT_ALLOWED`

#### Scenario: Desarrollo en localhost

- **WHEN** `origin = "http://localhost:3000"` y `rpId = "localhost"`
- **THEN** la validación es correcta

#### Scenario: Puerto no estándar en HTTPS

- **WHEN** `origin = "https://auth.tudominio.es:8443"` y `rpId = "auth.tudominio.es"`
- **THEN** el host responde `ORIGIN_NOT_ALLOWED`

### Requirement: Validación del llamador de la extensión

Si `allowed_extension_origins` contiene entradas, el host MUST comprobar el argumento que pasa el navegador. Para Chrome SHALL aceptar `chrome-extension://<id>` con o sin barra final; para Firefox SHALL aceptar el ID de la extensión. Si no coincide, MUST responder `ORIGIN_NOT_ALLOWED`.

#### Scenario: Extensión de Chrome autorizada

- **WHEN** el navegador pasa `chrome-extension://abcdefghijklmnop/` y la allowlist contiene `chrome-extension://abcdefghijklmnop`
- **THEN** la validación es correcta

#### Scenario: Extensión de Firefox autorizada

- **WHEN** el navegador pasa `immurok-passkey@atareao.es` y esa entrada está en la allowlist
- **THEN** la validación es correcta

#### Scenario: Allowlist vacía

- **WHEN** `allowed_extension_origins = []`
- **THEN** el host no valida el argumento y delega la restricción al manifiesto nativo
