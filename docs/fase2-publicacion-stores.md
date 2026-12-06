# Fase 2 — Publicación en stores (Chrome Web Store / Firefox AMO)

## Qué es

Cómo se empaqueta y publica la extensión MV3 de `immurok-passkey` en las dos
tiendas relevantes. Cubre el manifiesto de publicación, los iconos, el `.zip`
reproducible, los requisitos de revisión de cada store y el checklist de
release, con la versión coordinada con el crate Rust.

Nada de esto añade dependencias npm: los iconos y el `.zip` los generan dos
scripts propios que solo usan módulos nativos de Node (`node:zlib`, `node:fs`).

## Ficheros implicados

| Fichero | Responsabilidad |
|---|---|
| `extension/manifest.json` | MV3 canónico: iconos, `action`, `permissions`, `content_scripts`, `background` dual (Chrome + Firefox), `browser_specific_settings`. |
| `extension/icons/icon-{16,32,48,128}.png` | Iconos RGBA generados (no editar a mano). |
| `extension/scripts/make-icons.mjs` | Generador PNG determinista (encoder PNG propio sobre `zlib`). |
| `extension/scripts/zip.mjs` | Escritor ZIP mínimo (cabeceras + `deflateRawSync` + CRC32). |
| `extension/scripts/package.mjs` | Deriva el manifiesto por destino y escribe `dist/*.zip`. |
| `extension/test/unit/build.test.js` | Valida manifiesto, iconos (IHDR), contenido y reproducibilidad del zip. |
| `.github/workflows/release.yml` | En tag `v*`: verifica versión, tests, empaqueta y publica artifact. |
| `justfile` | `ext-check`, `ext-test`, `ext-icons`, `ext-package`. |

## Cómo funciona

### 1. Manifiesto dual

`extension/manifest.json` es la **única fuente de verdad** y declara el
background de los dos motores:

```json
"background": { "service_worker": "background.js", "scripts": ["background.js"] }
```

Ningún navegador acepta ese objeto tal cual:

- **Chrome** (MV3) rechaza `background.scripts` con
  `The 'background.scripts' key cannot be used with manifest_version 3`.
- **Firefox** no implementa `service_worker`; usa una event page
  (`background.scripts`).

Por eso `package.mjs` **deriva un manifiesto por destino** al empaquetar:

| Destino | Cambios sobre el manifiesto origen |
|---|---|
| Chrome / Edge | elimina `background.scripts` y `browser_specific_settings` |
| Firefox AMO | elimina `background.service_worker` y `minimum_chrome_version`; exige `browser_specific_settings.gecko.id` |

Ventaja: `just ext-check` y los tests validan una sola fuente, y el `.zip`
siempre contiene un manifiesto que el store acepta. Para probar en local:

```bash
just ext-package
mkdir -p /tmp/immurok-chrome && unzip -o dist/immurok-passkey-<version>.zip -d /tmp/immurok-chrome
# chrome://extensions → modo desarrollador → "Cargar descomprimida" → /tmp/immurok-chrome
```

### 2. Permisos (mínimos y justificados)

| Permiso | Por qué |
|---|---|
| `nativeMessaging` | Es el único canal con el host Rust (`es.atareao.immurok.passkey`). Sin él no hay passkeys. |

No se declara `host_permissions`: los `content_scripts` ya aportan sus `matches`
y el código no usa `tabs`, `scripting`, `storage`, `cookies` ni `webRequest`.
Ampliar esta lista exige justificarlo en la revisión de la tienda (ver más abajo).

`content_scripts`:

| Script | Mundo | Motivo |
|---|---|---|
| `inject.js` | `MAIN` | Debe envolver `navigator.credentials` en el contexto de la página. |
| `content.js` | `ISOLATED` | Recoge el PIN y pinta la UI en Shadow DOM, aislado de la página. |

`matches`: `https://*/*` (todo WebAuthn real), `http://localhost/*` y
`http://127.0.0.1/*` (harness de pruebas). No se inyecta en `http://` público.

### 3. Iconos

```bash
just ext-icons          # o: node extension/scripts/make-icons.mjs
```

Genera PNG RGBA 16/32/48/128 con un encoder propio (IHDR + IDAT `zlib` + IEND y
CRC32 de 256 entradas). Dibuja una llave blanca sobre un cuadrado redondeado con
degradado morado, con supersampling 4×4 para que a 16 px no se rompan los bordes.
Es **determinista**: mismo tamaño → mismos bytes (el test compara el hash byte a
byte tras regenerar). Si se rediseña el icono, se edita `make-icons.mjs` y se
regenera; no se toca el PNG a mano.

### 4. Empaquetado reproducible

```bash
just ext-package
# dist/immurok-passkey-<version>.zip          (Chrome Web Store / Edge Add-ons)
# dist/immurok-passkey-<version>-firefox.zip  (Firefox AMO)
```

- Contenido: **solo runtime** — `manifest.json`, `background.js`, `content.js`,
  `inject.js`, `icons/icon-{16,32,48,128}.png`. Quedan fuera `test/`, `scripts/`
  y `dist/`.
- ZIP propio (`zip.mjs`): sin ZIP64, sin cifrado, método `deflate` (o `store` si
  comprimir no reduce, como en los PNG). Fecha DOS fija `1980-01-01 00:00`,
  permisos `0644` y entradas ordenadas por nombre ⇒ **mismo SHA-256 en cada
  ejecución** (lo verifica el test y sirve para auditar el binario subido).
- El manifiesto del zip se re-serializa con `JSON.stringify(…, 2)`, así que el
  diff entre versión publicada y fuente es trivial.

### 5. Versionado coordinado con el crate

- `extension/manifest.json#version` debe ser semver de 3 partes (formato
  obligatorio en Chrome y AMO).
- Regla del test `version: coordinada con el crate`: **mismo major y minor no
  menor** que `Cargo.toml`. Fase 2 → extensión `0.2.0`; el crate sube a `0.2.0`
  en el PR de consolidación (M7). Un `feature` que cambie el protocolo
  Native Messaging debe bumpear ambos en el mismo PR.
- El tag de release (`v0.2.0`) lo verifica `release.yml` contra el manifiesto, y
  falla el job si no coinciden.

## Requisitos por tienda

### Chrome Web Store

| Requisito | Detalle |
|---|---|
| Cuenta de desarrollador | Pago único de 5 USD, verificación de identidad (persona o entidad). |
| Item | Un solo item por extensión; el `name` del manifiesto no puede cambiar sin nueva revisión. |
| Permisos | Cada permiso se justifica en el listing. `nativeMessaging` dispara **revisión manual**: hay que explicar que solo habla con un host local instalado por el usuario y que la clave privada nunca sale del host. |
| Privacidad | `Permisos de un solo propósito` + declaración de uso de datos (no se recogen datos personales; el PIN y las credenciales no salen del equipo). URL de política de privacidad obligatoria. |
| Código | Sin JS remoto ni `eval` (MV3 lo prohíbe). Aquí: vanilla, sin `eval`, sin CDN. |
| Imágenes | Icono 128×128 (ya en el zip) + 440×280 y 1400×560 para el listing. |
| Cuenta con MFA | Obligatoria para publicar. |

Notas de revisión frecuentes con `nativeMessaging`: si el revisor no ve el host
nativo, puede pedir pasos de reproducción. Documentar en el "Reviewer notes" el
comando `immurok-passkey install` (registra los manifiestos de Native Messaging)
y que sin host la extensión cede al autenticador del navegador.

### Firefox AMO (addons.mozilla.org)

| Requisito | Detalle |
|---|---|
| `browser_specific_settings.gecko.id` | `immurok-passkey@atareao.es`. Fijo: identifica la extensión y sus actualizaciones. |
| `strict_min_version` | `128.0` (necesario para `world: "MAIN"` en `content_scripts`). |
| Firma | AMO firma el `.zip` (se convierte en `.xpi`); sin firma solo carga en Firefox Developer Edition/Nightly con `xpinstall.signatures.required=false`. |
| Distribución | Subir el `.zip` sin firmar; AMO firma. Para autodistribución, versión "unlisted" y firma vía API key. |
| Datos | AMO pide declaración de recogida de datos y, con `nativeMessaging`, también revisión manual. |
| Revisión | Puede rechazar `world: "MAIN"` si el hook intercepta más de lo necesario; el código acota a `navigator.credentials`. |

## Cómo habilitar y desplegar (CI)

`.github/workflows/release.yml` se dispara con un tag `v*` (o a mano con
`workflow_dispatch`):

1. Comprueba que `v<version>` == `manifest.json#version` == `Cargo.toml#version`.
2. `node --check` de los 3 scripts + scripts de build, `jq` del manifiesto.
3. `node --test extension/test/unit/**/*.test.js` (incluye `build.test.js`).
4. `node extension/scripts/package.mjs` y sube `dist/*.zip` como artifact
   `extension-zips` (retención 30 días).
5. En tag, adjunta los dos `.zip` al GitHub Release.

Si no se quiere CI, el comando manual es:

```bash
just ext-check && just ext-test && just ext-package
# subir a mano dist/immurok-passkey-<version>.zip (Chrome) y
# dist/immurok-passkey-<version>-firefox.zip (AMO)
```

## Checklist de release

- [ ] `Cargo.toml#version` == `extension/manifest.json#version` (semver).
- [ ] `just ext-check` verde (sintaxis + `jq`).
- [ ] `just ext-test` verde (incluye `build.test.js`, 63 tests).
- [ ] `just ext-icons` ejecutado si cambió el diseño; PNG sin cambios inesperados en git.
- [ ] `just ext-package` genera los dos `.zip`; `unzip -t` sin errores.
- [ ] `unzip -l` muestra exactamente 8 ficheros (sin `test/`, `scripts/`, `dist/`).
- [ ] Carga manual: Chrome (unpacked desde el zip) y Firefox (`about:debugging`).
- [ ] E2E manual: registro + login usernameless con Pocket ID / harness.
- [ ] `CHANGELOG`/listing actualizado y capturas nuevas si cambia la UI.
- [ ] Notas de revisor para `nativeMessaging` (host local + `immurok-passkey install`).
- [ ] Tag `v<version>` empujado → `release.yml` verde → artifacts adjuntos.
- [ ] Subida a CWS y AMO; esperar revisión (24 h – 2 semanas).

## Decisiones

- **Manifiesto único con derivación en build** en lugar de dos ficheros
  mantenidos a mano: menos drift, y los tests cubren los dos destinos.
- **PNG y ZIP propios** en vez de `sharp`/`archiver`: cero dependencias npm (el
  repo no tiene `package.json`) y artefactos reproducibles byte a byte.
- **Icono geométrico generado**: reproducible en CI y diffeable; un diseñador
  puede sustituirlo dejando el mismo nombre/tamaño.
- **`dist/` ignorado por git**: los artefactos se producen en CI, no se versionan.

## Follow-ups

- Capturas 440×280 / 1400×560 y texto del listing para CWS (no automatizable).
- Sustituir el icono generado por uno de diseñador (mantener 16/32/48/128 RGBA).
- Evaluar `web_accessible_resources` si en el futuro `inject.js` debe cargar
  módulos adicionales en el mundo MAIN.
- Si se añade `storage` (cache de metadatos de credenciales), justificarlo en la
  revisión antes de publicar.
