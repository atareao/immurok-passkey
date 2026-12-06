/*
 * Tests de empaquetado y publicacion (M4): manifiesto MV3, iconos PNG y
 * artefacto .zip reproducible para Chrome Web Store / Firefox AMO.
 *
 * Solo usa modulos nativos de Node (`node:test`, `node:fs`, `node:zlib`) y
 * ejecuta los scripts de `extension/scripts/` como procesos hijos, igual que
 * lo hace `just ext-package`.
 */
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const EXT_ROOT = path.resolve(__dirname, "..", "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");
const MANIFEST_PATH = path.join(EXT_ROOT, "manifest.json");
const ICONS_DIR = path.join(EXT_ROOT, "icons");
const PACKAGE_SCRIPT = path.join(EXT_ROOT, "scripts", "package.mjs");

const ICON_SIZES = [16, 32, 48, 128];

// Ficheros de runtime que deben viajar en el .zip (rutas relativas al zip).
const RUNTIME_FILES = [
  "background.js",
  "content.js",
  "icons/icon-128.png",
  "icons/icon-16.png",
  "icons/icon-32.png",
  "icons/icon-48.png",
  "inject.js",
  "manifest.json"
];

// Claves retiradas de MV2 que el store rechaza o ignora silenciosamente.
const OBSOLETE_KEYS = [
  "browser_action",
  "page_action",
  "app",
  "background_page",
  "content_security_policy_string",
  "persistent"
];

function readManifest() {
  return JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
}

/** Lee las dimensiones/bitdepth de un PNG desde el chunk IHDR. */
function readPngHeader(file) {
  const buf = fs.readFileSync(file);
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.deepEqual(buf.subarray(0, 8), signature, `${file}: firma PNG invalida`);
  assert.equal(buf.subarray(12, 16).toString("ascii"), "IHDR", `${file}: falta IHDR`);
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
    bitDepth: buf[24],
    colorType: buf[25],
    bytes: buf.length
  };
}

/** Comprueba semver `MAJOR.MINOR.PATCH` (sin pre-release). */
function isSemver(value) {
  return typeof value === "string" && /^\d+\.\d+\.\d+$/.test(value);
}

function parseSemver(value) {
  return value.split(".").map((part) => Number.parseInt(part, 10));
}

/**
 * Descomprime un miembro del zip. Solo se usa con los ficheros que produce
 * `package.mjs` (metodo deflate, sin ZIP64, sin cifrado).
 */
function inflateMember(entry) {
  if (entry.method === 0) {
    return entry.raw;
  }
  assert.equal(entry.method, 8, "metodo de compresion inesperado");
  return require("node:zlib").inflateRawSync(entry.raw);
}

/** Parser minimo de ZIP: recorre cabeceras locales hasta el central directory. */
function readZip(file) {
  const buf = fs.readFileSync(file);
  const eocdSignature = 0x06054b50;
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0; i -= 1) {
    if (buf.readUInt32LE(i) === eocdSignature) {
      eocd = i;
      break;
    }
  }
  assert.notEqual(eocd, -1, `${file}: sin End Of Central Directory`);
  const entryCount = buf.readUInt16LE(eocd + 10);
  const centralOffset = buf.readUInt32LE(eocd + 16);
  const centralSize = buf.readUInt32LE(eocd + 12);

  const entries = [];
  let offset = 0;
  while (offset + 30 <= buf.length && buf.readUInt32LE(offset) === 0x04034b50) {
    const flags = buf.readUInt16LE(offset + 6);
    const method = buf.readUInt16LE(offset + 8);
    const crc = buf.readUInt32LE(offset + 14);
    const compressedSize = buf.readUInt32LE(offset + 18);
    const uncompressedSize = buf.readUInt32LE(offset + 22);
    const nameLength = buf.readUInt16LE(offset + 26);
    const extraLength = buf.readUInt16LE(offset + 28);
    const name = buf.subarray(offset + 30, offset + 30 + nameLength).toString("utf8");
    const dataStart = offset + 30 + nameLength + extraLength;
    const raw = buf.subarray(dataStart, dataStart + compressedSize);
    entries.push({ name, flags, method, crc, compressedSize, uncompressedSize, raw });
    offset = dataStart + compressedSize;
  }

  return { entries, entryCount, centralOffset, centralSize, bytes: buf.length };
}

function runPackage(outDir) {
  execFileSync(process.execPath, [PACKAGE_SCRIPT, "--out", outDir], {
    cwd: REPO_ROOT,
    stdio: "pipe"
  });
}

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "immurok-ext-"));
}

/** Borra un directorio temporal (ignora errores: es solo limpieza). */
function removeDir(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

/** Ejecuta un script de `extension/scripts/` como proceso hijo. */
function runScript(script, args) {
  execFileSync(process.execPath, [path.join(EXT_ROOT, "scripts", script), ...args], {
    cwd: REPO_ROOT,
    stdio: "pipe"
  });
}

test("manifest: MV3 con claves y metadatos obligatorios", () => {
  const manifest = readManifest();
  assert.equal(manifest.manifest_version, 3, "debe ser Manifest V3");
  assert.equal(typeof manifest.name, "string");
  assert.ok(manifest.name.length > 0 && manifest.name.length <= 75, "name fuera de rango del store");
  assert.equal(typeof manifest.description, "string");
  assert.ok(manifest.description.length <= 132, "description > 132 caracteres (limite CWS)");
  assert.ok(isSemver(manifest.version), `version no es semver: ${manifest.version}`);

  for (const key of OBSOLETE_KEYS) {
    assert.equal(manifest[key], undefined, `clave obsoleta presente: ${key}`);
  }

  // `host_permissions` amplias obligan a justificar cada host en la revision:
  // los content_scripts declaran sus propios `matches`, asi que no hacen falta.
  assert.equal(manifest.host_permissions, undefined, "host_permissions no debe declararse");
  assert.ok(Array.isArray(manifest.content_scripts) && manifest.content_scripts.length > 0);
});

test("manifest: permisos minimos y justificados", () => {
  const manifest = readManifest();
  assert.deepEqual(manifest.permissions, ["nativeMessaging"], "solo nativeMessaging");
  // Permisos que delatarian features no implementadas (o ampliarian la superficie).
  for (const forbidden of ["tabs", "scripting", "storage", "webRequest", "cookies", "history"]) {
    assert.ok(!manifest.permissions.includes(forbidden), `permiso no justificado: ${forbidden}`);
  }
});

test("manifest: background dual Chrome/Firefox y AMO", () => {
  const manifest = readManifest();
  assert.equal(manifest.background.service_worker, "background.js", "Chrome MV3 service worker");
  assert.deepEqual(manifest.background.scripts, ["background.js"], "Firefox event page");
  assert.equal(manifest.background.persistent, undefined, "persistent es MV2");

  const gecko = manifest.browser_specific_settings && manifest.browser_specific_settings.gecko;
  assert.ok(gecko, "falta browser_specific_settings.gecko (AMO)");
  assert.match(gecko.id, /^[^@\s]+@[^@\s]+$/, "gecko.id debe ser un id de extension");
  assert.match(gecko.strict_min_version, /^\d+\.\d+(\.\d+)?$/, "strict_min_version invalido");
});

test("manifest: iconos declarados coinciden con los ficheros", () => {
  const manifest = readManifest();
  assert.ok(manifest.icons, "falta icons");
  assert.ok(manifest.action && manifest.action.default_icon, "falta action.default_icon");

  for (const size of ICON_SIZES) {
    const key = String(size);
    const iconPath = manifest.icons[key];
    assert.ok(iconPath, `falta icons.${key}`);
    assert.ok(fs.existsSync(path.join(EXT_ROOT, iconPath)), `no existe ${iconPath}`);
    assert.ok(manifest.action.default_icon[key], `falta action.default_icon.${key}`);
  }
});

test("iconos: PNG RGBA con dimensiones correctas", () => {
  for (const size of ICON_SIZES) {
    const file = path.join(ICONS_DIR, `icon-${size}.png`);
    assert.ok(fs.existsSync(file), `falta ${file}`);
    const header = readPngHeader(file);
    assert.equal(header.width, size, `${file}: ancho`);
    assert.equal(header.height, size, `${file}: alto`);
    assert.equal(header.bitDepth, 8, `${file}: bit depth`);
    assert.equal(header.colorType, 6, `${file}: debe ser RGBA`);
  }
});

test("iconos: reproducibles (misma semilla, mismos bytes)", () => {
  // Determinismo INTRA-entorno: dos ejecuciones independientes del generador en
  // el mismo entorno deben producir bytes identicos. No se comparan contra los
  // PNG versionados: `deflateSync` (zlib del runner) y el redondeo en coma
  // flotante del supersampling pueden variar entre entornos aunque el dibujo sea
  // el mismo, lo que hacia el test fragil en CI.
  const first = tmpDir();
  const second = tmpDir();
  try {
    for (const outDir of [first, second]) {
      runScript("make-icons.mjs", ["--out", outDir]);
    }
    for (const size of ICON_SIZES) {
      const name = `icon-${size}.png`;
      const a = fs.readFileSync(path.join(first, name));
      const b = fs.readFileSync(path.join(second, name));
      assert.ok(a.equals(b), `${name} no es reproducible entre ejecuciones (misma semilla, distintos bytes)`);
      // La generacion tambien debe producir PNG validos con el tamano pedido.
      const generated = readPngHeader(path.join(first, name));
      assert.equal(generated.width, size, `${name}: ancho generado`);
      assert.equal(generated.height, size, `${name}: alto generado`);
    }
  } finally {
    removeDir(first);
    removeDir(second);
  }

  // Los PNG versionados deben existir y ser PNG validos RGBA del tamano
  // declarado; su contenido concreto no se compara entre entornos.
  for (const size of ICON_SIZES) {
    const file = path.join(ICONS_DIR, `icon-${size}.png`);
    assert.ok(fs.existsSync(file), `falta ${file}`);
    const header = readPngHeader(file);
    assert.equal(header.width, size, `${file}: ancho`);
    assert.equal(header.height, size, `${file}: alto`);
  }
});

test("zip Chrome: contiene solo ficheros de runtime", () => {
  const outDir = tmpDir();
  runPackage(outDir);
  const version = readManifest().version;
  const zipPath = path.join(outDir, `immurok-passkey-${version}.zip`);
  assert.ok(fs.existsSync(zipPath), `no se genero ${zipPath}`);

  const zip = readZip(zipPath);
  const names = zip.entries.map((entry) => entry.name).sort();
  assert.deepEqual(names, RUNTIME_FILES, "contenido inesperado en el zip Chrome");
  assert.equal(zip.entryCount, RUNTIME_FILES.length);

  for (const entry of zip.entries) {
    assert.equal(entry.flags & 0x1, 0, "el zip no debe estar cifrado");
    const data = inflateMember(entry);
    assert.equal(data.length, entry.uncompressedSize, `${entry.name}: tamano declarado`);
  }

  // Nada de test/, scripts/ ni builds previos.
  for (const name of names) {
    assert.ok(!name.startsWith("test/"), `el zip incluye test/: ${name}`);
    assert.ok(!name.startsWith("scripts/"), `el zip incluye scripts/: ${name}`);
    assert.ok(!name.startsWith("dist/"), `el zip incluye dist/: ${name}`);
  }

  const manifest = JSON.parse(inflateMember(zip.entries.find((e) => e.name === "manifest.json")).toString("utf8"));
  assert.equal(manifest.background.service_worker, "background.js", "Chrome necesita service_worker");
  assert.equal(manifest.background.scripts, undefined, "Chrome rechaza background.scripts en MV3");
  assert.equal(manifest.browser_specific_settings, undefined, "Chrome no usa browser_specific_settings");
});

test("zip Firefox: manifest con event page y gecko id", () => {
  const outDir = tmpDir();
  runPackage(outDir);
  const version = readManifest().version;
  const zipPath = path.join(outDir, `immurok-passkey-${version}-firefox.zip`);
  assert.ok(fs.existsSync(zipPath), `no se genero ${zipPath}`);

  const zip = readZip(zipPath);
  assert.deepEqual(zip.entries.map((e) => e.name).sort(), RUNTIME_FILES);
  const manifest = JSON.parse(inflateMember(zip.entries.find((e) => e.name === "manifest.json")).toString("utf8"));
  assert.deepEqual(manifest.background.scripts, ["background.js"]);
  assert.equal(manifest.background.service_worker, undefined, "Firefox no soporta service_worker");
  assert.ok(manifest.browser_specific_settings.gecko.id, "AMO exige gecko.id");
});

test("zip: artefacto reproducible byte a byte", () => {
  const first = tmpDir();
  const second = tmpDir();
  runPackage(first);
  runPackage(second);
  const version = readManifest().version;
  for (const name of [`immurok-passkey-${version}.zip`, `immurok-passkey-${version}-firefox.zip`]) {
    const a = fs.readFileSync(path.join(first, name));
    const b = fs.readFileSync(path.join(second, name));
    assert.ok(a.equals(b), `${name} no es reproducible (timestamps o CRC inestables)`);
  }
});

test("version: coordinada con el crate (manifest >= Cargo.toml)", () => {
  const manifest = readManifest();
  const cargo = fs.readFileSync(path.join(REPO_ROOT, "Cargo.toml"), "utf8");
  const match = cargo.match(/^\s*version\s*=\s*"(\d+\.\d+\.\d+)"/m);
  assert.ok(match, "no se encontro version en Cargo.toml");
  const crate = parseSemver(match[1]);
  const ext = parseSemver(manifest.version);
  // La extension no puede adelantar el major/minor del crate que la sirve.
  assert.ok(
    ext[0] === crate[0] && ext[1] >= crate[1],
    `version de extension ${manifest.version} no coordina con crate ${match[1]}`
  );
});
