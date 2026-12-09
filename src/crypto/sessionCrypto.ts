import {
  bigIntByteLength,
  bigIntToFixedBytes,
  bytesToHex,
  hexToBytes,
} from './bigintMath';
import type { DHGroup } from './groups';

export type PartyId = 'client' | 'server';
export type CipherMode = 'aes-gcm' | 'caesar';

/**
 * 256 phonetically distinct words for 32-bit (4-word) Short Authentication Strings (SAS).
 */
export const SAS_WORDLIST: readonly string[] = [
  'acorn', 'agate', 'alder', 'amber', 'anchor', 'anise', 'anvil', 'apex',
  'apron', 'arbor', 'arch', 'arrow', 'aspen', 'atlas', 'attic', 'audio',
  'azure', 'badge', 'baker', 'balsa', 'banjo', 'barge', 'basil', 'basin',
  'baton', 'bayou', 'beach', 'beacon', 'bevel', 'birch', 'bison', 'blade',
  'blaze', 'bluff', 'board', 'bolus', 'bough', 'boxer', 'brace', 'braid',
  'brass', 'bread', 'breeze', 'brick', 'brine', 'brook', 'brush', 'bugle',
  'cabin', 'cable', 'cacao', 'cairn', 'camel', 'canal', 'candy', 'canoe',
  'caper', 'cargo', 'carob', 'cedar', 'cello', 'chalk', 'charm', 'chess',
  'chime', 'chisel', 'cider', 'cinder', 'citrus', 'clamp', 'clasp', 'cliff',
  'cloak', 'clock', 'cloud', 'clove', 'coach', 'coast', 'cobra', 'cocoa',
  'comet', 'conch', 'copper', 'coral', 'cornet', 'cove', 'crane', 'crate',
  'creek', 'crest', 'crisp', 'crown', 'crumb', 'crust', 'cubic', 'cumin',
  'cupid', 'curry', 'curve', 'cypress', 'dagger', 'daisy', 'dance', 'delta',
  'denim', 'depot', 'derby', 'diode', 'diver', 'dowel', 'draft', 'drake',
  'drift', 'drill', 'drone', 'druid', 'dune', 'dusk', 'eagle', 'easel',
  'ebony', 'eddy', 'egret', 'elder', 'ember', 'enamel', 'epoch', 'ergot',
  'etch', 'fable', 'facet', 'falcon', 'farad', 'fennel', 'ferry', 'fiber',
  'field', 'fig', 'finch', 'fjord', 'flank', 'flare', 'flask', 'flint',
  'flute', 'focus', 'forge', 'folio', 'fossa', 'foyer', 'frame', 'frost',
  'fudge', 'fungi', 'gable', 'gale', 'gamma', 'garnet', 'gauge', 'gavel',
  'gecko', 'genie', 'geode', 'ginkgo', 'glade', 'glaze', 'gleam', 'glide',
  'glint', 'globe', 'gloom', 'glory', 'gloss', 'glyph', 'gnome', 'gourd',
  'grain', 'grape', 'graph', 'gravel', 'grebe', 'griddle', 'grove', 'guava',
  'guild', 'gusto', 'habit', 'harbor', 'hazel', 'hearth', 'heath', 'helix',
  'heron', 'hinge', 'hippo', 'holly', 'honey', 'hound', 'hover', 'hummus',
  'hydra', 'hyena', 'ibis', 'icicle', 'igloo', 'indigo', 'ingot', 'inlet',
  'ionic', 'iris', 'irony', 'islet', 'ivory', 'jackal', 'jade', 'jasper',
  'jaunt', 'javel', 'jelly', 'jetty', 'jigsaw', 'jockey', 'joker', 'joule',
  'joust', 'jumbo', 'junco', 'juniper', 'kayak', 'keel', 'kelp', 'kestrel',
  'kettle', 'khaki', 'kiln', 'kiosk', 'knoll', 'koala', 'krill', 'label',
  'ladle', 'lagoon', 'larch', 'laser', 'latch', 'lathe', 'laurel', 'lava',
  'ledge', 'lemur', 'lens', 'lilac', 'linen', 'lizard', 'llama', 'locket',
];

const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

function concatBytes(chunks: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const chunk of chunks) total += chunk.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

function uint32BE(n: number): Uint8Array {
  const buf = new Uint8Array(4);
  const view = new DataView(buf.buffer);
  view.setUint32(0, n, false);
  return buf;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Computes transcript hash SHA-256(len || p || g || A || B) using fixed-width
 * big-endian encoding of length byteLength(p) for every group element.
 * Binding HKDF salt to this transcript guarantees that key confirmation and
 * SAS fingerprints cover the entire handshake view.
 */
export async function computeTranscriptHash(
  p: bigint,
  g: bigint,
  clientPublic: bigint,
  serverPublic: bigint,
): Promise<Uint8Array> {
  const width = bigIntByteLength(p);
  const encoded = concatBytes([
    UTF8_ENCODER.encode('dh-workbench-v1|transcript|'),
    uint32BE(width),
    bigIntToFixedBytes(p, width),
    bigIntToFixedBytes(g, width),
    bigIntToFixedBytes(clientPublic, width),
    bigIntToFixedBytes(serverPublic, width),
  ]);
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(encoded));
  return new Uint8Array(digest);
}

/**
 * Generates a vertically symmetric 5x5 pixel matrix from bytes [4..5] (15 bits)
 * of the SAS output. Because `sasHex` covers bytes [0..5] (48 bits total:
 * bytes [0..3] for the 4 words and bytes [4..5] for the 15-bit identicon),
 * matching `sasHex` guarantees both the words and pixel identicon match bit-for-bit.
 */
export function buildSasIdenticon(sasBytes: Uint8Array): readonly (readonly boolean[])[] {
  const grid: boolean[][] = [];
  const bitPool = ((sasBytes[4] ?? 0) << 8) | (sasBytes[5] ?? 0);

  let bitCursor = 0;
  for (let row = 0; row < 5; row++) {
    const line: boolean[] = [false, false, false, false, false];
    for (let col = 0; col < 3; col++) {
      const on = ((bitPool >> bitCursor) & 1) === 1;
      bitCursor += 1;
      line[col] = on;
      line[4 - col] = on;
    }
    grid.push(line);
  }

  return grid;
}

export interface DerivedSessionMaterial {
  readonly sharedSecret: bigint;
  readonly transcriptHashHex: string;
  readonly clientToServerKey: CryptoKey;
  readonly serverToClientKey: CryptoKey;
  readonly sasWords: readonly [string, string, string, string];
  readonly sasHex: string;
  readonly sasIdenticon: readonly (readonly boolean[])[];
  readonly caesarShiftAmount: number;
}

/**
 * Derives direction-separated AES-256-GCM keys and an out-of-band SAS
 * fingerprint from the Diffie-Hellman shared secret using HKDF-SHA-256.
 *
 * IKM is fixed-length big-endian s padded to byteLength(p).
 * Salt is the SHA-256 transcript hash covering (p, g, clientPub, serverPub).
 */
export async function deriveSessionMaterial(
  sharedSecret: bigint,
  group: DHGroup,
  clientPublicSeen: bigint,
  serverPublicSeen: bigint,
): Promise<DerivedSessionMaterial> {
  const ikmBytes = bigIntToFixedBytes(sharedSecret, bigIntByteLength(group.p));
  const saltBytes = await computeTranscriptHash(
    group.p,
    group.g,
    clientPublicSeen,
    serverPublicSeen,
  );

  const ikmKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(ikmBytes),
    { name: 'HKDF' },
    false,
    ['deriveKey', 'deriveBits'],
  );

  const saltBuffer = toArrayBuffer(saltBytes);

  const [clientToServerKey, serverToClientKey, sasRawBits] = await Promise.all([
    crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: saltBuffer,
        info: toArrayBuffer(UTF8_ENCODER.encode('dh-workbench-v1|aes-256-gcm|client->server')),
      },
      ikmKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    ),
    crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: saltBuffer,
        info: toArrayBuffer(UTF8_ENCODER.encode('dh-workbench-v1|aes-256-gcm|server->client')),
      },
      ikmKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    ),
    crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: saltBuffer,
        info: toArrayBuffer(UTF8_ENCODER.encode('dh-workbench-v1|sas-fingerprint')),
      },
      ikmKey,
      128,
    ),
  ]);

  const sasBytes = new Uint8Array(sasRawBits);
  const sasWords: [string, string, string, string] = [
    SAS_WORDLIST[sasBytes[0]!]!,
    SAS_WORDLIST[sasBytes[1]!]!,
    SAS_WORDLIST[sasBytes[2]!]!,
    SAS_WORDLIST[sasBytes[3]!]!,
  ];

  const sasHex = bytesToHex(sasBytes.subarray(0, 6), true)
    .match(/.{1,4}/g)!
    .join('-');

  return {
    sharedSecret,
    transcriptHashHex: bytesToHex(saltBytes),
    clientToServerKey,
    serverToClientKey,
    sasWords,
    sasHex,
    sasIdenticon: buildSasIdenticon(sasBytes),
    caesarShiftAmount: Number(sharedSecret % 26n),
  };
}

export function buildFrameAad(epoch: number, from: PartyId, seq: number): string {
  return `dh-workbench-v1|epoch:${epoch}|from:${from}|seq:${seq}`;
}

export interface EncryptedAesPayload {
  readonly ivHex: string;
  readonly ciphertextHex: string;
  readonly tagHex: string;
  readonly aadText: string;
}

const GCM_TAG_BYTES = 16;
const GCM_IV_BYTES = 12;

export async function encryptAesGcm(
  key: CryptoKey,
  plaintext: string,
  aadText: string,
): Promise<EncryptedAesPayload> {
  const iv = new Uint8Array(GCM_IV_BYTES);
  crypto.getRandomValues(iv);

  const encryptedBuffer = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(UTF8_ENCODER.encode(aadText)),
      tagLength: GCM_TAG_BYTES * 8,
    },
    key,
    toArrayBuffer(UTF8_ENCODER.encode(plaintext)),
  );

  const combined = new Uint8Array(encryptedBuffer);
  const ctEnd = combined.length - GCM_TAG_BYTES;
  const ciphertext = combined.subarray(0, ctEnd);
  const tag = combined.subarray(ctEnd);

  return {
    ivHex: bytesToHex(iv),
    ciphertextHex: bytesToHex(ciphertext),
    tagHex: bytesToHex(tag),
    aadText,
  };
}

export type AesDecryptResult =
  | { readonly ok: true; readonly plaintext: string }
  | { readonly ok: false; readonly error: string };

export async function decryptAesGcm(
  key: CryptoKey,
  ivHex: string,
  ciphertextHex: string,
  tagHex: string,
  aadText: string,
): Promise<AesDecryptResult> {
  try {
    const iv = hexToBytes(ivHex);
    const ciphertext = hexToBytes(ciphertextHex);
    const tag = hexToBytes(tagHex);
    if (iv.length !== GCM_IV_BYTES || tag.length !== GCM_TAG_BYTES) {
      return {
        ok: false,
        error: 'Malformed frame: IV must be 12 bytes and GCM auth tag must be 16 bytes.',
      };
    }

    const combined = concatBytes([ciphertext, tag]);
    const decryptedBuffer = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(UTF8_ENCODER.encode(aadText)),
        tagLength: GCM_TAG_BYTES * 8,
      },
      key,
      toArrayBuffer(combined),
    );
    return {
      ok: true,
      plaintext: UTF8_DECODER.decode(new Uint8Array(decryptedBuffer)),
    };
  } catch {
    return {
      ok: false,
      error:
        'AES-256-GCM authentication tag verification failed — ciphertext, IV, tag, or AAD was tampered with or key does not match.',
    };
  }
}

/**
 * Flips a single byte (XOR 0xFF) inside a hex string copy for interactive
 * AES-GCM tamper testing without mutating the immutable stored wire frame.
 */
export function flipHexByte(hex: string, byteIndex: number): string {
  const bytes = hexToBytes(hex);
  if (bytes.length === 0) return hex;
  const idx = ((byteIndex % bytes.length) + bytes.length) % bytes.length;
  bytes[idx] = bytes[idx]! ^ 0xff;
  return bytesToHex(bytes);
}

/**
 * Classic Caesar cipher (homage to original 2019 project).
 * Shifts ASCII A-Z / a-z modulo 26; leaves non-ASCII / digits / punctuation
 * untouched — illustrating how toy substitution ciphers leak structure.
 */
export function caesarShift(text: string, amount: number): string {
  const shift = ((Math.trunc(amount) % 26) + 26) % 26;
  if (shift === 0) return text;

  let out = '';
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      out += String.fromCharCode(((code - 65 + shift) % 26) + 65);
    } else if (code >= 97 && code <= 122) {
      out += String.fromCharCode(((code - 97 + shift) % 26) + 97);
    } else {
      out += text[i]!;
    }
  }
  return out;
}

// Standard English letter frequencies (%) for chi-squared ranking in Eve's Caesar brute-force.
const ENGLISH_FREQ: readonly number[] = [
  8.167, 1.492, 2.782, 4.253, 12.702, 2.228, 2.015, 6.094, 6.966, 0.153,
  0.772, 4.025, 2.406, 6.749, 7.507, 1.929, 0.095, 5.987, 6.327, 9.056,
  2.758, 0.978, 2.36, 0.15, 1.974, 0.074,
];

export interface CaesarCandidate {
  readonly shift: number;
  readonly candidatePlaintext: string;
  readonly chiSquared: number;
}

export interface CaesarBruteForceReport {
  readonly hasAsciiLetters: boolean;
  readonly candidates: readonly CaesarCandidate[];
}

/**
 * Eve's brute-force solver across all 26 Caesar shifts (0–25), ranked by
 * English letter-frequency chi-squared score when ASCII letters are present.
 */
export function bruteForceCaesar(ciphertext: string): CaesarBruteForceReport {
  const results: CaesarCandidate[] = [];
  let hasAsciiLetters = false;

  for (let shift = 0; shift < 26; shift++) {
    const plain = caesarShift(ciphertext, -shift);
    const counts = new Array<number>(26).fill(0);
    let totalLetters = 0;

    for (let i = 0; i < plain.length; i++) {
      const code = plain.charCodeAt(i);
      if (code >= 65 && code <= 90) {
        counts[code - 65]! += 1;
        totalLetters += 1;
      } else if (code >= 97 && code <= 122) {
        counts[code - 97]! += 1;
        totalLetters += 1;
      }
    }

    if (totalLetters > 0) hasAsciiLetters = true;

    let chiSquared = 0;
    if (totalLetters > 0) {
      for (let idx = 0; idx < 26; idx++) {
        const expected = (ENGLISH_FREQ[idx]! / 100) * totalLetters;
        const diff = counts[idx]! - expected;
        chiSquared += (diff * diff) / expected;
      }
    }

    results.push({
      shift,
      candidatePlaintext: plain,
      chiSquared: Number(chiSquared.toFixed(2)),
    });
  }

  return {
    hasAsciiLetters,
    candidates: hasAsciiLetters
      ? results.sort((a, b) => a.chiSquared - b.chiSquared)
      : results,
  };
}
