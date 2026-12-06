# Proveedores de desbloqueo (keyring y TPM2)

## Why

Con el almacén cifrado (v2) el PIN es obligatorio en **cada** operación: `create`, `get` y
`discoverable` derivan Argon2id del PIN por frame, sin caché. Es la decisión correcta para el
cifrado en reposo, pero convierte cada login en "teclear 6 dígitos + huella". El usuario pide
poder desbloquear sin PIN sin renunciar al cifrado.

## What Changes

- Nuevo concepto de **proveedor de desbloqueo** (`storage_config.provider`):
  - `pin` (actual y por defecto): clave maestra = Argon2id(PIN, salt); canario valida el PIN.
  - `keyring`: 32 bytes aleatorios custodiados por el Secret Service del escritorio.
  - `tpm2`: 32 bytes aleatorios sellados al TPM y liberados sin intervención.
- El formato de los blobs (`age` + AES-GCM, sin salt por blob) **no cambia**: solo cambia el
  origen de la clave maestra de 32 bytes.
- `resolve_session` pasa a resolver según el proveedor: con `keyring`/`tpm2` el PIN es ignorado
  (si llega) y, si el material no está disponible, se responde `UNLOCK_UNAVAILABLE`.
- Nuevo subcomando `immurok-passkey unlock`:
  - `provider`: informa del proveedor activo.
  - `set-pin` / `set-keyring` / `set-tpm2`: cambian de proveedor y **re-cifran** canario y blobs
    en una única transacción, reutilizando la maquinaria de `rotate_pin`.
- `pin migrate` / `pin rotate` quedan restringidos al proveedor `pin`, con error explícito en
  otro caso.

## Impact

- Capabilities: `crypto` (origen de la clave), `credential-store` (proveedor y re-cifrado),
  `cli-install` (`unlock`), `native-messaging` (resolución de sesión sin PIN).
- Dependencias nuevas: `keyring` 3 con `sync-secret-service` (D-Bus, sin runtime async).
  Para TPM2 se evalúa `tss-esapi` (libtss2 ya instalada) con `systemd-creds` como alternativa;
  la decisión se documenta en `docs/unlock-providers.md`.
- Requisito operativo para el E2E de TPM2: pertenecer al grupo `tss`.
- Riesgo asumido y documentado: con `keyring`/`tpm2` el desbloqueo queda ligado a la sesión del
  usuario o al hardware; quien controle esa sesión/equipo abre el almacén. Es un intercambio
  explícito de comodidad por resistencia frente a robo del fichero.
