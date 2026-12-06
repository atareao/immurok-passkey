# Proveedores de desbloqueo (pin / keyring / tpm2)

## Qué es

El almacén de credenciales cifra cada blob con una **clave maestra de 32
bytes**. El proveedor decide de dónde sale esa clave; el formato de los blobs
no cambia. Hoy hay tres proveedores, persistidos en
`storage_config.provider`:

| Proveedor | Origen de la clave | Material persistido | PIN |
|---|---|---|---|
| `pin` | Argon2id del PIN + `kdf_salt` | solo el salt y el canario | sí |
| `keyring` | 32 bytes aleatorios en el Secret Service (D-Bus) | nada (ni en disco ni en la BD) | no |
| `tpm2` | 32 bytes aleatorios sellados al TPM | `<db_dir>/master.key.tpm` (`0600`) | no |

Invariantes:

- La clave siempre tiene 32 bytes de CSPRNG; nunca se deriva del PIN salvo en
  `pin`.
- El material en claro **nunca** se persiste: con `tpm2` solo va a disco el
  blob sellado.
- Si el proveedor no puede entregar su clave, la respuesta es
  `UNLOCK_UNAVAILABLE`. No hay caída a otro proveedor, a un PIN ni a texto
  claro.
- Cambiar de proveedor es un `rekey` atómico: canario, blobs y `provider`
  cambian en la misma transacción.

## Ficheros implicados

| Fichero | Responsabilidad |
|---|---|
| `src/crypto/provider.rs` | `UnlockProvider` y su forma persistida (`pin|keyring|tpm2`). |
| `src/crypto/keyring_provider.rs` | `SecretStore`, `KeyringProvider`, `generate_master_key`, mock de fichero (debug). |
| `src/crypto/tpm_provider.rs` | `TpmBackend`, `TpmProvider`, `TssBackend` (tss-esapi), mock `MemoryTpm` (debug). |
| `src/storage/sqlite.rs` | `provider()`, `resolve_session()`, `rekey()`, `open_with_backends()`. |
| `src/cli/unlock.rs` | `unlock provider|set-pin|set-keyring|set-tpm2`. |

## Requisitos de compilación y de ejecución

Compilar requiere detectar por `pkg-config` la `dbus-1` que usa el proveedor
`keyring` (`keyring` → `dbus-secret-service` → `dbus` → `libdbus-sys`). El
proveedor `tpm2` es un feature de cargo (`tpm2`, activo por defecto) y añade
`tss2-esys` → `libtss2`:

| Distribución | Paquete |
|---|---|
| Arch | `sudo pacman -S tpm2-tss dbus pkgconf` |
| Debian/Ubuntu | `sudo apt install libtss2-dev libdbus-1-dev pkg-config` |

La CI de `.github/workflows/ci.yml` cubre las dos variantes: el job `rust`
instala `libtss2-dev`, `libdbus-1-dev` y `pkg-config`; el job
`rust-no-default-features` instala solo `libdbus-1-dev` y `pkg-config`.

### Matriz de compilación

| Build | Feature `tpm2` | Dependencias del sistema | `unlock set-tpm2` |
|---|---|---|---|
| `cargo build` | sí (default) | `libtss2-dev` + `libdbus-1-dev` + `pkg-config` | disponible |
| `cargo build --no-default-features` | no | `libdbus-1-dev` + `pkg-config` | no |

Sin el feature `tpm2` no se enlaza `libtss2` en absoluto, de modo que el
binario arranca en un host sin TSS 2.0. A cambio, `unlock set-tpm2` falla con
`built without tpm2 support`, y si una BD persistida tiene
`provider = 'tpm2'` el desbloqueo responde `UNLOCK_UNAVAILABLE` (no hay
caída a otro proveedor).

El enlazado de `libdbus-1` es **dinámico**: `libdbus-1` tiene que estar
presente también en el host donde corre el binario, en las dos variantes, o el
proveedor `keyring` no puede abrir el Secret Service.

## Ventana de crash al cambiar de proveedor

El material del proveedor nuevo se custodia **antes** del `rekey`, y se verifica
leyéndolo de vuelta (`keyring.load()` / `tpm.load()`) antes de tocar la base de
datos:

1. Se genera y custodia la clave nueva (entrada del Secret Service o blob
   sellado).
2. Se relee y se compara byte a byte con la clave generada. Si no coincide, el
   comando aborta sin modificar la BD y borra el material huérfano.
3. Solo entonces se ejecuta el `rekey` atómico. Si falla, se borra el material
   del proveedor nuevo.

Aun así queda una ventana mínima: un corte de energía **entre** el paso 1 y el
paso 3 deja una entrada o un blob huérfanos que ningún store usa. Son
inofensivos (no descifran nada) y una nueva ejecución de `unlock set-*` los
reemplaza; no hay recuperación automática de esa basura.

## Cómo deshacer todo y volver a `pin`

Siempre se puede volver al proveedor `pin` mientras el proveedor actual todavía
entregue su clave:

```bash
# desde keyring o tpm2: solo pide el PIN nuevo
immurok-passkey unlock set-pin

# comprobar el resultado
immurok-passkey unlock provider        # pin (schema v3, encrypted, key_epoch: 0)
immurok-passkey pin status
```

`schema v3` añade `key_epoch`, la generación de la clave maestra: `rekey` la
incrementa para que una petición con un epoch viejo no pueda escribir.

Al terminar se borra el material del proveedor anterior (entrada del Secret
Service o `master.key.tpm`). Si ese material ya se perdió (entrada borrada, blob
sin copia), no se puede re-cifrar desde ahí: restaura la entrada o el blob, o
recurre a una copia de seguridad de la BD y un proveedor con clave disponible.

## Cómo funciona `tpm2`

1. `TpmProvider::store_key()` genera 32 bytes y los sella con el TPM.
2. El objeto sellado es un *sealed data object* de TPM 2.0 (keyed-hash con
   esquema nulo) cuyo padre es el **SRK**: primario restringido AES-128-CFB de
   descifrado en la jerarquía `owner`, sin auth de usuario.
3. El SRK se persiste en el handle `0x81000001` la primera vez. Si el TPM
   rechaza la persistencia (jerarquía bloqueada, firmware sin slots), se usa el
   primario transitorio, que es determinista para el mismo *seed*.
4. El blob serializado (`master.key.tpm`) es
   `magic "IMMTPM01" | u32 LE len(public) | TPM2B_PUBLIC | TPM2B_PRIVATE`, con
   escritura atómica (`.tmp` + `rename`) y modo `0600`.
5. Al desbloquear, `resolve_session` lee el blob, lo carga bajo el SRK y
   desella la clave. El PIN que llegue en la petición se ignora.

Al cambiar a otro proveedor se borra el blob sellado (y al cambiar a
`keyring`, la entrada del Secret Service): el material viejo ya no descifra
nada. Si el `rekey` falla, se borra el material del proveedor *nuevo* que se
hubiera custodiado antes de empezar.

### Modelo de amenaza

El objeto sellado **no** lleva política de PCR: se desella con el TPM sin
medir el estado del arranque.

- **Protege** ante robo del fichero o de la copia de la BD: el blob copiado a
  otra máquina no se puede desellar (`UNLOCK_UNAVAILABLE`) y sin el TPM no hay
  clave.
- **No protege** ante un equipo comprometido en marcha: quien pueda hablar con
  `/dev/tpmrm0` puede desellar. Ligarlo a PCRs endurecería ese caso a cambio
  de romper el desbloqueo tras actualizaciones de kernel/bootloader; queda
  fuera de alcance.

## Elección del backend: `tss-esapi` 7.7.0

Sondeo: `/usr/include/tss2/tss2_esys.h`, `clang` y `pkg-config tss2-esys`
4.2.2 presentes.

- **`tss-esapi` 7.7.0** (elegido): binding oficial de la ESAPI de TSS 2.0,
  sella objetos nativos del TPM bajo un SRK, sin `unsafe` propio. La build usa
  los bindings pregenerados de `tss-esapi-sys` 0.6; `cargo check` pasa sin
  invocar bindgen.
- **`systemd-creds`** (descartado): habría requerido parsear la salida de un
  binario externo, sin control del padre ni del formato del blob, y con otro
  modelo de ficheros (`/var/lib/systemd/credential.secret`). Se mantiene como
  plan B si el TPM del equipo no expone ESAPI.

## Requisito operativo: grupo `tss`

`/dev/tpmrm0` pertenece a `root:tss` y solo lo lee el grupo `tss`. Sin esa
pertenencia, `unlock set-tpm2` falla con un mensaje que lo explica:

```bash
sudo usermod -aG tss "$USER"   # cerrar y volver a abrir la sesión
ls -l /dev/tpmrm0
```

## Variables de entorno

| Variable | Efecto |
|---|---|
| `IMMUROK_PASSKEY_KEYRING_MOCK_FILE` | Solo build debug: sustituye el Secret Service por un fichero. |
| `IMMUROK_PASSKEY_TPM_DEVICE` | Solo build debug: cambia el nodo del TPM (tests del camino "sin TPM"). |
| `IMMUROK_PASSKEY_DATA_DIR` | Redirige el directorio de datos (BD + blob sellado). |

Los mocks (`MemorySecretStore`, `FileSecretStore`, `MemoryTpm`) se compilan con
`cfg(debug_assertions)` y no existen en release. El fichero del mock de keyring
(`IMMUROK_PASSKEY_KEYRING_MOCK_FILE`) guarda la clave en claro y prefija las
cuentas con `mock:`; el binario debug emite un aviso por `stderr` cuando la
variable está activa.

## Cómo se usa

```bash
immurok-passkey unlock provider          # pin|keyring|tpm2 + esquema
immurok-passkey unlock set-keyring       # pide el PIN actual si el proveedor es pin
immurok-passkey unlock set-tpm2          # sella al TPM; pide el PIN actual si es pin
immurok-passkey unlock set-pin           # vuelve a PIN; pide solo el PIN nuevo
```

Volver a `pin` desde `tpm2` no pide el PIN actual: la clave se desella del TPM.
`unlock set-pin` y `unlock set-keyring` eliminan el blob sellado al terminar;
`unlock set-tpm2` elimina la entrada del keyring si el proveedor anterior era
`keyring`.

Repetir `unlock set-keyring`/`unlock set-tpm2` cuando ya es el proveedor activo
**no** es un no-op ciego: se comprueba que el material existe y abre la BD. Si
la entrada o el blob desaparecieron, el comando falla con `UNLOCK_UNAVAILABLE` y
un mensaje accionable, sin presentar un "unchanged" falso.

### Si algo falla

- `UNLOCK_UNAVAILABLE` con "tss": falta el grupo o el nodo del TPM.
- `UNLOCK_UNAVAILABLE` con "another machine": el blob se selló en otro equipo
  (o el TPM se limpió). Hay que volver a activar `tpm2` con
  `unlock set-tpm2` partiendo de un proveedor que aún tenga la clave.
- `UNLOCK_UNAVAILABLE` con "persistent storage root key": otra herramienta
  persistió el handle `0x81000001` con otra plantilla y su Name no coincide con
  el blob; límpialo con `tpm2_evictcontrol -C o -c 0x81000001` y reintenta.
- Blob borrado: `resolve_session` no puede desellar; para recuperar el acceso
  hay que restaurar el blob (copia) o volver a sellar con la clave vigente.

## Limitaciones conocidas

- **Límite de tamaño del blob sellado:** `TpmProvider::load` abre el fichero y
  lee como máximo `MAX_BLOB_LEN + 1` = 4097 bytes con `Read::take`. El límite se
  aplica **al leer**, no con un `metadata().len()` previo: un fichero que crece
  o se sustituye entre la comprobación y la lectura (TOCTOU) no puede
  bufferizarse entero. Un blob mayor se rechaza con `UNLOCK_UNAVAILABLE` sin
  cargarlo en memoria.
- **`chmod` posterior al `rename`:** el blob se crea `0600` con `OpenOptions` y
  el `rename` conserva ese modo, así que el `set_permissions` que viene después
  es defensivo (solo corrige un destino que una ejecución anterior dejó más
  abierto). Si falla se registra con `tracing::debug!` y `seal()` sigue
  devolviendo `Ok`: en ese punto el blob ya está publicado, y devolver `Err`
  dejaría un `master.key.tpm` huérfano (el `?` de `set_tpm2` no ejecuta su
  limpieza). Cualquier fallo **anterior** al `rename` borra el `.tmp`, así que
  un `seal()` fallido no deja restos.
- **`unlock provider` es de solo lectura de verdad:** abre con
  `CredentialStore::open_read_only` (`SQLITE_OPEN_READ_ONLY`, sin
  `ensure_schema`), así que informar del proveedor no crea el fichero ni aplica
  las columnas v2 a un store v1.

## Decisiones y follow-ups

- Sin política de PCR (ver modelo de amenaza).
- La E2E real con `/dev/tpmrm0` está cubierta por un test `#[ignore]` en
  `tests/tpm_provider.rs`; se ejecuta tras añadir el usuario al grupo `tss`.
- E2E manual verificada (pin → keyring → tpm2 → pin sobre 11 credenciales, las
  11 cifradas, `provider=pin` al cierre y sin material del proveedor anterior) y
  auditoría `rust-reviewer` cerrada. Queda para el cierre de fase: `openspec
  archive`, commit y PR.
