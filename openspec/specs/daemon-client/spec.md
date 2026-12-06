# daemon-client Specification

## Purpose
Define la comunicación con `immurok-daemon` para obtener una verificación biométrica fresca antes de cada registro o firma.

## Requirements

### Requirement: Resolución del socket

El cliente MUST usar `IMMUROK_SOCKET` si está definido, luego `socket_path` de la configuración y, por defecto, `/run/immurok/pam.sock`. MUST NOT usar `agent.sock`, reservado al agente SSH.

#### Scenario: Override por entorno

- **WHEN** `IMMUROK_SOCKET=/tmp/pam.sock`
- **THEN** el cliente conecta a `/tmp/pam.sock` aunque la configuración indique otra ruta

#### Scenario: Valor por defecto

- **WHEN** no hay override ni configuración
- **THEN** el cliente conecta a `/run/immurok/pam.sock`

### Requirement: Protocolo FP:VERIFY

El cliente SHALL abrir una conexión Unix por operación, enviar exactamente `FP:VERIFY\n` y leer una única línea de respuesta acotada a 64 KiB. MUST interpretar `OK:MATCH` como verificado, `OK:NO_MATCH` como huella incorrecta, `DENY:*` y `ERROR:*` como fallo del daemon, y cualquier otra respuesta como error de protocolo.

#### Scenario: Huella correcta

- **WHEN** el daemon responde `OK:MATCH`
- **THEN** el cliente devuelve `Verified`

#### Scenario: Huella incorrecta

- **WHEN** el daemon responde `OK:NO_MATCH`
- **THEN** el cliente devuelve `Denied`

#### Scenario: Dispositivo no conectado

- **WHEN** el daemon responde `ERROR:NOT_CONNECTED`
- **THEN** el cliente devuelve `Unavailable`

#### Scenario: Respuesta inesperada

- **WHEN** el daemon responde una línea que no empieza por `OK:`, `DENY:` ni `ERROR:`
- **THEN** el cliente devuelve `Unavailable` sin bloquear el host

### Requirement: Timeout y fallos de transporte

El cliente MUST aplicar `verify_timeout_secs` (por defecto 40 s) y MUST mapear el timeout a `VERIFY_TIMEOUT`. Un socket ausente, permiso denegado o conexión reseteada MUST mapearse a `DAEMON_UNAVAILABLE`. Ningún fallo de transporte MUST provocar panic.

#### Scenario: Sin respuesta

- **WHEN** el daemon acepta la conexión pero no responde en el plazo
- **THEN** el cliente cierra la conexión y devuelve `Timeout`

#### Scenario: Socket ausente

- **WHEN** la ruta del socket no existe
- **THEN** el cliente devuelve `Unavailable` inmediatamente

#### Scenario: Reset por credenciales de peer

- **WHEN** el daemon cierra la conexión con reset tras rechazar al uid
- **THEN** el cliente devuelve `Unavailable` y el host aplica fallback

### Requirement: Frescura de la verificación

Cada registro o firma MUST realizar su propia llamada a `FP:VERIFY`. El cliente MUST NOT reutilizar el resultado de una verificación anterior ni mantener conexiones abiertas entre operaciones.

#### Scenario: Dos firmas seguidas

- **WHEN** se solicitan dos autenticaciones consecutivas
- **THEN** se realizan dos conexiones y dos `FP:VERIFY` independientes
