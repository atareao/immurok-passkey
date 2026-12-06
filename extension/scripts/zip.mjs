/*
 * Escritor ZIP minimo y reproducible, sin dependencias.
 *
 * Solo cubre lo que necesita el empaquetado de la extension: entradas
 * deflate (o store), sin cifrado, sin ZIP64, sin carpetas explicitas. Fija
 * fecha DOS 1980-01-01 y permisos 0644 para que dos ejecuciones produzcan
 * bytes identicos (el test de reproducibilidad compara los .zip byte a byte).
 *
 * Formato: [local header + datos]* [central directory] [EOCD].
 */
import { deflateRawSync } from "node:zlib";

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

export function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

// 1980-01-01 00:00:00 en formato MS-DOS (fecha minima valida del formato).
const DOS_TIME = 0x0000;
const DOS_DATE = 0x0021;
// Bit 11 = nombres UTF-8.
const FLAG_UTF8 = 0x0800;
const METHOD_DEFLATE = 8;
const METHOD_STORE = 0;

function localHeader(entry) {
  const header = Buffer.alloc(30);
  header.writeUInt32LE(0x04034b50, 0);
  header.writeUInt16LE(20, 4); // version needed
  header.writeUInt16LE(FLAG_UTF8, 6);
  header.writeUInt16LE(entry.method, 8);
  header.writeUInt16LE(DOS_TIME, 10);
  header.writeUInt16LE(DOS_DATE, 12);
  header.writeUInt32LE(entry.crc, 14);
  header.writeUInt32LE(entry.compressed.length, 18);
  header.writeUInt32LE(entry.uncompressed.length, 22);
  header.writeUInt16LE(entry.nameBuffer.length, 26);
  header.writeUInt16LE(0, 28); // extra length
  return header;
}

function centralHeader(entry) {
  const header = Buffer.alloc(46);
  header.writeUInt32LE(0x02014b50, 0);
  header.writeUInt16LE(0x031e, 4); // made by: UNIX, version 3.0
  header.writeUInt16LE(20, 6); // version needed
  header.writeUInt16LE(FLAG_UTF8, 8);
  header.writeUInt16LE(entry.method, 10);
  header.writeUInt16LE(DOS_TIME, 12);
  header.writeUInt16LE(DOS_DATE, 14);
  header.writeUInt32LE(entry.crc, 16);
  header.writeUInt32LE(entry.compressed.length, 20);
  header.writeUInt32LE(entry.uncompressed.length, 24);
  header.writeUInt16LE(entry.nameBuffer.length, 28);
  header.writeUInt16LE(0, 30); // extra length
  header.writeUInt16LE(0, 32); // comment length
  header.writeUInt16LE(0, 34); // disk number start
  header.writeUInt16LE(0, 36); // internal attributes
  header.writeUInt32LE((0o100644 << 16) >>> 0, 38); // external attributes: -rw-r--r--
  header.writeUInt32LE(entry.offset, 42);
  return header;
}

/**
 * Construye un ZIP a partir de `{ name, data }[]`.
 * Las entradas se ordenan por nombre para que el orden sea estable aunque el
 * sistema de ficheros devuelva los ficheros en otro orden.
 */
export function buildZip(files) {
  const entries = [...files]
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((file) => {
      const uncompressed = Buffer.isBuffer(file.data) ? file.data : Buffer.from(file.data);
      const deflated = deflateRawSync(uncompressed, { level: 9 });
      // Si comprimir no ayuda (PNG ya comprimido), se guarda tal cual.
      const useDeflate = deflated.length < uncompressed.length;
      return {
        name: file.name,
        nameBuffer: Buffer.from(file.name, "utf8"),
        crc: crc32(uncompressed),
        uncompressed,
        compressed: useDeflate ? deflated : uncompressed,
        method: useDeflate ? METHOD_DEFLATE : METHOD_STORE,
        offset: 0
      };
    });

  const locals = [];
  let offset = 0;
  for (const entry of entries) {
    entry.offset = offset;
    const header = localHeader(entry);
    // Orden en disco: cabecera local, nombre, datos comprimidos.
    locals.push(header, entry.nameBuffer, entry.compressed);
    offset += header.length + entry.nameBuffer.length + entry.compressed.length;
  }

  const centralParts = [];
  let centralSize = 0;
  for (const entry of entries) {
    const header = centralHeader(entry);
    centralParts.push(header, entry.nameBuffer);
    centralSize += header.length + entry.nameBuffer.length;
  }

  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4); // disk number
  end.writeUInt16LE(0, 6); // central directory start disk
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...locals, ...centralParts, end]);
}
