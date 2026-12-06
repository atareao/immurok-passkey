# CLI de PIN (`immurok-passkey pin`)

El cifrado en reposo (age + Argon2id, esquema v2) solo se activa desde la CLI. Este
documento cubre las tres acciones del subcomando `pin`, cómo se introduce el PIN, los
códigos de salida y las precauciones antes de migrar.

Ficheros implicados: `src/cli/pin.rs` (lógica testeable), `src/main.rs` (cableado,
códigos de salida), `openspec/changes/fase3-cli-pin/specs/cli-install/spec.md`
(contrato), `tests/cli_pin.rs` (E2E).

## Qué hace cada acción

| Acción | Qué hace | Pide PIN |
|---|---|---|
| `pin status` | Informa de la versión de esquema y de si el almacén está cifrado. No crea ni modifica la base de datos. | No |
| `pin migrate` | Deriva la clave maestra con Argon2id (parámetros por defecto), **genera** el canario y re-cifra en **una transacción** todos los `private_key_der`, que quedan `NULL`. Guarda `kdf_salt` y `canary` en `storage_config` y sube `schema_version` a 2. Idempotente. | Sí (1 línea) |
| `pin rotate` | Valida el PIN actual contra el canario y re-cifra canario y blobs en una transacción con la clave del PIN nuevo. El PIN anterior deja de valer. | Sí (2 líneas) |

Ejemplos (el PIN nunca se escribe en la línea de comandos):

```console
$ immurok-passkey pin status
not encrypted (schema v1)

$ read -rsp 'PIN: ' PIN; printf '%s\n' "$PIN" | immurok-passkey pin migrate
migrated: 12, skipped: 0

$ immurok-passkey pin status
encrypted (schema v2)

$ read -rsp 'PIN: ' PIN; printf '%s\n' "$PIN" | immurok-passkey pin rotate
PIN rotated (re-encrypted 12 credentials)
```

`read -rsp` es solo un ejemplo de tubería: el PIN viaja por stdin, no por argv. Si se
pasa como argumento (`pin migrate 1234`, `--pin`, `--pin=…`) la CLI falla con código 2 y
un mensaje fijo que **no repite el valor**; `--pin` no existe como opción y el help no lo
anuncia.

## PIN por stdin

El PIN se lee **siempre de la entrada estándar**, nunca de argumentos: así no queda en el
historial del shell ni en `ps`/`/proc/<pid>/cmdline`. Reglas:

- **TTY:** si stdin es un terminal, se usa `rpassword::prompt_password`: el prompt se
  escribe en el terminal (stderr) y **no hay eco**, el PIN no se ve al teclearlo.
- **Tubería:** si stdin no es un terminal, se lee **una línea** acotada por PIN (`rotate`
  consume dos: actual y nueva). La lectura se limita a 130 bytes, así que una línea
  infinita no crece en memoria.
- Se recorta el salto de línea (`\n` o `\r\n`).
- Debe tener entre **4 y 128 caracteres**; fuera de rango ⇒ error de uso (código 2) sin
  tocar la BD: el PIN se valida **antes** de crear o abrir el almacén.
- El PIN no se escribe en stdout, ni en stderr, ni en logs. El prompt va a stderr y stdout
  solo lleva el resultado. Se guarda en `Zeroizing<String>` para borrarlo de memoria al
  terminar, también en la ruta de error.

```console
$ read -rsp 'PIN: ' PIN; printf '%s\n' "$PIN" | immurok-passkey pin rotate
$ immurok-passkey pin rotate        # en TTY: pide "current PIN:" y "new PIN:" sin eco
```

## `pin status` no crea el almacén

Si `credentials.db` no existe, `status` **no lo crea**: imprime en stdout la ruta donde
se esperaba el almacén y termina con código 1.

```console
$ immurok-passkey pin status
no credential store (/home/alice/.local/share/immurok-passkey/credentials.db)
$ echo $?
1
```

Si existe, lo abre, informa y termina con 0. La apertura solo reconcilia el esquema de un
almacén ya existente (operación idempotente); no crea directorios ni ficheros.

`pin migrate` sí puede crear el almacén: sobre un directorio vacío lo inicializa ya
cifrado (v2, `migrated: 0`), útil para fijar el PIN antes de registrar credenciales.

## Copia de seguridad antes de migrar

`pin migrate` es **irreversible**: los `private_key_der` se sustituyen por ciphertext y no
hay vuelta atrás sin el PIN. Haz copia del fichero antes de ejecutarlo:

```console
$ cp ~/.local/share/immurok-passkey/credentials.db \
     ~/.local/share/immurok-passkey/credentials.db.v1.bak
$ immurok-passkey pin status          # confirma "not encrypted (schema v1)"
$ read -rsp 'PIN: ' PIN; printf '%s\n' "$PIN" | immurok-passkey pin migrate
```

La base vive en `$IMMUROK_PASSKEY_DATA_DIR/credentials.db` si defines la variable, o en
`$XDG_DATA_HOME/immurok-passkey/credentials.db`, o por defecto en
`~/.local/share/immurok-passkey/credentials.db`.

## Canario: se genera al migrar, se valida al reabrir

En v1 no hay canario. `pin migrate` lo **genera** (cifra un texto fijo conocido con la
clave derivada del PIN) y lo guarda en `storage_config`. La **validación** del canario
ocurre después, en la rama idempotente: al repetir `pin migrate` sobre una base ya v2 (o
al abrir el almacén con `unlock`) se descifra el canario para saber si el PIN es correcto
sin descifrar ninguna credencial. Por eso equivocarse de PIN en v2 es barato.

## Irreversibilidad y pérdida de PIN

La clave maestra se deriva del PIN con Argon2id y un `kdf_salt` por almacén. **Si olvidas
el PIN, no hay recuperación**: no existe clave de recuperación, escrow ni backdoor. La
única salida es restaurar una copia de seguridad anterior a la migración (v1 en claro) o
registrar credenciales nuevas (`schema_version` no se puede bajar con la CLI).

Nota operativa: una vez en v2, identificar el PIN erróneo es barato (se valida el canario,
sin descifrar credenciales), pero equivocarse repetidamente no bloquea el almacén: no hay
límite de intentos en el diseño actual.

## Rotación de PIN

`pin rotate` cambia el PIN sin volver a v1: re-cifra canario y blobs con la clave nueva en
una transacción. Si algo falla, la transacción se revierte y el PIN anterior sigue
funcionando. El `kdf_salt` **no cambia** en la rotación (el nuevo PIN se deriva con la sal
persistida).

El mensaje informa del número **real de blobs re-cifrados** (`encrypted_blob IS NOT NULL`),
no del número de filas: una credencial sin material de clave no se toca.

```console
$ read -rsp 'PIN: ' PIN; printf '%s\n' "$PIN" | immurok-passkey pin rotate
PIN rotated (re-encrypted 12 credentials)
$ immurok-passkey list        # sigue listando las mismas credenciales
```

## Códigos de salida

| Código | Significado |
|---|---|
| `0` | Éxito (incluye `pin migrate` idempotente sobre v2: `migrated: 0`). |
| `2` | Error de uso: PIN fuera de rango (4..=128), stdin vacío, `--pin` como argumento, argumento posicional en `pin`, prefijo de `revoke` inválido o subcomando desconocido. |
| `1` | Error de dominio: PIN incorrecto (`InvalidPin`), almacén no cifrado al rotar, fallo de SQLite/IO, base corrupta, o `pin status` sin almacén. |

Los resultados van a **stdout**; los errores, a **stderr** con prefijo `error:`, de forma
**independiente de `RUST_LOG`** (tracing queda solo para detalle estructurado). Ningún
mensaje incluye el PIN ni material de clave.

## Tests

- Unitarios en `src/cli/pin.rs` (I/O inyectado: `Cursor`/`Vec<u8>`): lectura acotada,
  validación de longitud, migración/rotación y conteo real de blobs. El camino TTY
  (`rpassword`) no es automatizable sin pseudo-terminal; el camino no-TTY es el que cubren
  los tests.
- E2E en `tests/cli_pin.rs`: `status` sin almacén no crea `credentials.db`; PIN corto por
  stdin sale con 2 y deja la BD byte-idéntica; PIN incorrecto sale con 1 con `error:` en
  stderr incluso con `RUST_LOG=off`; `pin migrate 1234` y `--pin=…` salen con 2 sin eco del
  valor; migración idempotente en dos procesos distintos; y el ciclo completo
  migrate → rotate con verificación en disco.

## Validación E2E (2026-12-06)

BD real migrada con `pin migrate` (6 credenciales). E2E en Brave Origin con la extensión
desempaquetada y el host release:

- `create` clásico sobre BD cifrada ⇒ el host responde `INVALID_PIN` y la extensión abre el
  PinPrompt; con el PIN correcto la credencial se crea (`private_key_der` NULL, `encrypted_blob`
  no nulo).
- `create` con `residentKey: "required"` ⇒ `credProps.rk = true` y `discoverable = 1`.
- `get` usernameless (`allowCredentials: []`) ⇒ aserción con `userHandle` y `signCount`
  incrementado sobre una credencial migrada desde v1 (prueba de que la migración conserva las
  claves utilizables).
- Estado final: 10 credenciales, **10 cifradas, 0 en claro**.
