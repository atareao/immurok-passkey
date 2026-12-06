#!/usr/bin/env node
/*
 * Genera los iconos PNG de la extension sin dependencias npm.
 *
 * Escribe PNG RGBA (color type 6, bit depth 8) a mano: IHDR + IDAT
 * (deflate raw de las scanlines con filtro 0) + IEND, con CRC32 propio.
 * La imagen es una "llave" estilizada sobre un cuadrado redondeado, dibujada
 * con supersampling 4x4 para que bordes y agujeros queden suaves a 16 px.
 *
 * Determinista: mismo tamano -> mismos bytes (sin timestamps ni aleatoriedad),
 * de modo que el test de reproducibilidad y el .zip sean estables.
 *
 * Uso: node extension/scripts/make-icons.mjs [--out <dir>]
 */
import { deflateSync } from "node:zlib";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SIZES = [16, 32, 48, 128];
const EXT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// Paleta (identidad atareao: morado profundo + blanco).
const BG_TOP = [79, 70, 229]; // #4f46e5
const BG_BOTTOM = [67, 56, 202]; // #4338ca
const FG = [255, 255, 255];

const SUPERSAMPLE = 4;

/* ---------------------------------------------------------------- PNG core */

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length, 0);
  const typeAndData = Buffer.concat([Buffer.from(type, "ascii"), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(typeAndData), 0);
  return Buffer.concat([length, typeAndData, crc]);
}

function encodePng(width, height, rgba) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type: RGBA
  ihdr[10] = 0; // deflate
  ihdr[11] = 0; // adaptive filtering
  ihdr[12] = 0; // no interlace

  // Scanlines con filtro 0 (None): el deflate de zlib se encarga de comprimir.
  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }

  return Buffer.concat([
    signature,
    chunk("IHDR", ihdr),
    chunk("IDAT", deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0))
  ]);
}

/* ------------------------------------------------------------- dibujo (SDF) */

/** Cuadrado redondeado centrado en el lienzo, cubre `inset` de margen. */
function insideRoundedSquare(x, y, size, inset, radius) {
  const min = inset;
  const max = size - inset;
  if (x < min || x > max || y < min || y > max) {
    return false;
  }
  // Esquinas: solo el area fuera del circulo de radio `radius` se descarta.
  const cx = Math.min(Math.max(x, min + radius), max - radius);
  const cy = Math.min(Math.max(y, min + radius), max - radius);
  const dx = x - cx;
  const dy = y - cy;
  return dx * dx + dy * dy <= radius * radius;
}

/** Llave horizontal: anillo (bow) + vastago + dos dientes. */
function insideKey(x, y, size) {
  const u = x / size;
  const v = y / size;
  const cy = 0.5;
  const cx = 0.3;
  const outer = 0.175;
  const inner = 0.075;
  const shaft = 0.055; // semi-grosor
  const shaftEnd = 0.82;

  const dx = u - cx;
  const dy = v - cy;
  const dist = Math.hypot(dx, dy);
  if (dist <= outer && dist >= inner) {
    return true;
  }

  // Vastago desde el centro del anillo hasta el extremo.
  if (u >= cx && u <= shaftEnd && Math.abs(dy) <= shaft) {
    return true;
  }

  // Dientes inferiores (dos muescas hacia abajo).
  const toothTop = cy + shaft;
  const toothBottom = cy + shaft + 0.11;
  if (v >= toothTop && v <= toothBottom) {
    if ((u >= 0.6 && u <= 0.66) || (u >= 0.72 && u <= 0.78)) {
      return true;
    }
  }

  return false;
}

function mix(base, over, coverage) {
  return [
    Math.round(base[0] * (1 - coverage) + over[0] * coverage),
    Math.round(base[1] * (1 - coverage) + over[1] * coverage),
    Math.round(base[2] * (1 - coverage) + over[2] * coverage)
  ];
}

function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const inset = size * 0.02;
  const radius = size * 0.22;
  const step = 1 / SUPERSAMPLE;
  const samples = SUPERSAMPLE * SUPERSAMPLE;

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      let bgHits = 0;
      let keyHits = 0;
      for (let sy = 0; sy < SUPERSAMPLE; sy += 1) {
        for (let sx = 0; sx < SUPERSAMPLE; sx += 1) {
          const px = x + (sx + 0.5) * step;
          const py = y + (sy + 0.5) * step;
          if (!insideRoundedSquare(px, py, size, inset, radius)) {
            continue;
          }
          bgHits += 1;
          if (insideKey(px, py, size)) {
            keyHits += 1;
          }
        }
      }

      const alpha = Math.round((bgHits / samples) * 255);
      const keyCoverage = bgHits === 0 ? 0 : keyHits / bgHits;
      // Degradado vertical suave en el fondo para que no parezca plano.
      const t = y / Math.max(1, size - 1);
      const base = [
        Math.round(BG_TOP[0] * (1 - t) + BG_BOTTOM[0] * t),
        Math.round(BG_TOP[1] * (1 - t) + BG_BOTTOM[1] * t),
        Math.round(BG_TOP[2] * (1 - t) + BG_BOTTOM[2] * t)
      ];
      const [r, g, b] = mix(base, FG, keyCoverage);
      const offset = (y * size + x) * 4;
      rgba[offset] = r;
      rgba[offset + 1] = g;
      rgba[offset + 2] = b;
      rgba[offset + 3] = alpha;
    }
  }

  return encodePng(size, size, rgba);
}

/* --------------------------------------------------------------------- main */

function parseArgs(argv) {
  const outIndex = argv.indexOf("--out");
  if (outIndex !== -1 && argv[outIndex + 1]) {
    return { outDir: path.resolve(argv[outIndex + 1]) };
  }
  return { outDir: path.join(EXT_ROOT, "icons") };
}

const { outDir } = parseArgs(process.argv.slice(2));
fs.mkdirSync(outDir, { recursive: true });

for (const size of SIZES) {
  const file = path.join(outDir, `icon-${size}.png`);
  fs.writeFileSync(file, renderIcon(size));
  process.stdout.write(`icon ${size}x${size} -> ${path.relative(process.cwd(), file)}\n`);
}
