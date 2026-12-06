#!/usr/bin/env node
/*
 * Empaqueta la extension en .zip listos para tienda, sin dependencias npm.
 *
 * Genera dos artefactos con SOLO los ficheros de runtime:
 *   dist/immurok-passkey-<version>.zip          -> Chrome Web Store / Edge
 *   dist/immurok-passkey-<version>-firefox.zip  -> Firefox AMO
 *
 * El manifiesto origen (`extension/manifest.json`) declara el background de
 * ambos motores para que `just ext-check` valide una sola fuente de verdad.
 * Chrome rechaza `background.scripts` en MV3 y Firefox no implementa
 * `service_worker`, asi que aqui se deriva un manifiesto por destino.
 *
 * Uso: node extension/scripts/package.mjs [--out <dir>]
 * Salida cero si todo va bien; imprime los ficheros y su tamano.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { buildZip } from "./zip.mjs";

const EXT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REPO_ROOT = path.resolve(EXT_ROOT, "..");

// Unica lista blanca de lo que viaja al usuario final.
const RUNTIME_FILES = [
  "manifest.json",
  "background.js",
  "content.js",
  "inject.js",
  "icons/icon-16.png",
  "icons/icon-32.png",
  "icons/icon-48.png",
  "icons/icon-128.png"
];

function parseArgs(argv) {
  const outIndex = argv.indexOf("--out");
  if (outIndex !== -1 && argv[outIndex + 1]) {
    return { outDir: path.resolve(argv[outIndex + 1]) };
  }
  return { outDir: path.join(REPO_ROOT, "dist") };
}

function readManifest() {
  return JSON.parse(fs.readFileSync(path.join(EXT_ROOT, "manifest.json"), "utf8"));
}

function dropEmpty(obj) {
  for (const key of Object.keys(obj)) {
    if (obj[key] === undefined) {
      delete obj[key];
    }
  }
  return obj;
}

/** Manifiesto para Chrome: service worker, sin claves exclusivas de Gecko. */
export function chromeManifest(source) {
  const manifest = structuredClone(source);
  delete manifest.background.scripts;
  // `browser_specific_settings` no lo usa Chrome y solo genera ruido en la revision.
  delete manifest.browser_specific_settings;
  return dropEmpty(manifest);
}

/** Manifiesto para Firefox: event page (`scripts`), sin service worker. */
export function firefoxManifest(source) {
  const manifest = structuredClone(source);
  delete manifest.background.service_worker;
  delete manifest.minimum_chrome_version;
  if (!manifest.browser_specific_settings) {
    throw new Error("manifest.json sin browser_specific_settings: AMO lo exige");
  }
  return dropEmpty(manifest);
}

function collectFiles(manifest) {
  const files = [];
  const seen = new Set();
  for (const name of RUNTIME_FILES) {
    const relative = name === "manifest.json" ? null : name;
    const data =
      relative === null
        ? Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, "utf8")
        : fs.readFileSync(path.join(EXT_ROOT, relative));
    if (relative !== null) {
      seen.add(relative);
    }
    files.push({ name, data });
  }
  return files;
}

function main() {
  const { outDir } = parseArgs(process.argv.slice(2));
  const source = readManifest();
  const version = source.version;
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error(`version del manifiesto no es semver: ${version}`);
  }

  // Falla pronto si falta cualquier fichero de runtime (iconos sin generar, etc).
  for (const name of RUNTIME_FILES) {
    const file = path.join(EXT_ROOT, name);
    if (!fs.existsSync(file)) {
      throw new Error(`falta ${name} en extension/: ejecuta 'node extension/scripts/make-icons.mjs'`);
    }
  }

  fs.mkdirSync(outDir, { recursive: true });

  const targets = [
    { suffix: "", manifest: chromeManifest(source) },
    { suffix: "-firefox", manifest: firefoxManifest(source) }
  ];

  const written = [];
  for (const target of targets) {
    const zipName = `immurok-passkey-${version}${target.suffix}.zip`;
    const zipPath = path.join(outDir, zipName);
    const zip = buildZip(collectFiles(target.manifest));
    fs.writeFileSync(zipPath, zip);
    written.push({ name: zipName, files: RUNTIME_FILES.length, bytes: zip.length });
  }

  for (const artifact of written) {
    process.stdout.write(
      `${artifact.name}  ${artifact.files} ficheros  ${(artifact.bytes / 1024).toFixed(1)} KiB\n`
    );
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
