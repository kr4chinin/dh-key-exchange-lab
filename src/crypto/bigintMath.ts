/**
 * Pure BigInt modular arithmetic, primality testing, unbiased CSPRNG sampling,
 * and canonical byte serialization for Diffie-Hellman cryptography.
 *
 * Educational note: JavaScript BigInt arithmetic is NOT constant-time with
 * respect to timing side-channels. This implementation is cryptographically
 * accurate in math and protocol structure for interactive learning, not a
 * replacement for hardened native TLS libraries.
 */

export interface ModPowTraceStep {
  readonly stepNumber: number;
  readonly bitIndex: number;
  readonly bit: 0 | 1;
  readonly beforeSquare: bigint;
  readonly afterSquare: bigint;
  readonly afterMultiply: bigint;
}

export interface ModPowTrace {
  readonly base: bigint;
  readonly exponent: bigint;
  readonly modulus: bigint;
  readonly result: bigint;
  readonly totalBits: number;
  readonly squareCount: number;
  readonly multiplyCount: number;
  readonly isElided: boolean;
  readonly elidedCount: number;
  readonly headSteps: readonly ModPowTraceStep[];
  readonly tailSteps: readonly ModPowTraceStep[];
}

const SMALL_PRIMES: readonly bigint[] = [
  2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n,
  53n, 59n, 61n, 67n, 71n, 73n, 79n, 83n, 89n, 97n, 101n, 103n, 107n, 109n,
  113n, 127n, 131n, 137n, 139n, 149n, 151n, 157n, 163n, 167n, 173n,
];

/**
 * Deterministic Miller-Rabin witness bases (first 12 primes) are proven exact
 * for all integers < 3.186 * 10^23 (well above 2^64). For integers >= 2^64,
 * additional CSPRNG random witness bases are tested.
 */
const DETERMINISTIC_MR_BASES: readonly bigint[] = [
  2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n,
];

const TWO_POW_64 = 1n << 64n;

export function bigIntBitLength(value: bigint): number {
  if (value < 0n) {
    throw new RangeError('bigIntBitLength expects a non-negative integer.');
  }
  if (value === 0n) return 0;
  return value.toString(2).length;
}

export function bigIntByteLength(value: bigint): number {
  const bits = bigIntBitLength(value);
  return Math.max(1, Math.ceil(bits / 8));
}

export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= 0n) {
    throw new RangeError('Modulus must be a positive integer.');
  }
  if (exponent < 0n) {
    throw new RangeError('Exponent must be non-negative.');
  }
  if (modulus === 1n) {
    return 0n;
  }

  let result = 1n;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exponent;

  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    b = (b * b) % modulus;
    e >>= 1n;
  }

  return result;
}

/**
 * Executes MSB-to-LSB binary square-and-multiply modular exponentiation while
 * recording a bounded trace suitable for interactive inspection (elides the
 * interior on large exponents such as 2048-bit RFC 3526 Group 14).
 */
export function modPowTrace(
  base: bigint,
  exponent: bigint,
  modulus: bigint,
  maxFullSteps = 40,
  edgeSteps = 10,
): ModPowTrace {
  if (modulus <= 0n) {
    throw new RangeError('Modulus must be a positive integer.');
  }
  if (exponent < 0n) {
    throw new RangeError('Exponent must be non-negative.');
  }

  const normalizedBase = ((base % modulus) + modulus) % modulus;

  if (modulus === 1n || exponent === 0n) {
    return {
      base: normalizedBase,
      exponent,
      modulus,
      result: modulus === 1n ? 0n : 1n,
      totalBits: exponent === 0n ? 1 : bigIntBitLength(exponent),
      squareCount: 0,
      multiplyCount: 0,
      isElided: false,
      elidedCount: 0,
      headSteps: [],
      tailSteps: [],
    };
  }

  const bits = exponent.toString(2);
  const totalBits = bits.length;
  const shouldElide = totalBits > maxFullSteps;

  const headSteps: ModPowTraceStep[] = [];
  const tailSteps: ModPowTraceStep[] = [];
  let acc = 1n;
  let squareCount = 0;
  let multiplyCount = 0;

  for (let i = 0; i < totalBits; i++) {
    const bit: 0 | 1 = bits[i] === '1' ? 1 : 0;
    const beforeSquare = acc;
    const afterSquare = i === 0 ? 1n : (beforeSquare * beforeSquare) % modulus;
    if (i > 0) squareCount += 1;

    let afterMultiply = afterSquare;
    if (bit === 1) {
      afterMultiply = (afterSquare * normalizedBase) % modulus;
      multiplyCount += 1;
    }
    acc = afterMultiply;

    const recordStep =
      !shouldElide || i < edgeSteps || i >= totalBits - edgeSteps;

    if (recordStep) {
      const step: ModPowTraceStep = {
        stepNumber: i + 1,
        bitIndex: totalBits - 1 - i,
        bit,
        beforeSquare,
        afterSquare,
        afterMultiply,
      };
      if (!shouldElide || i < edgeSteps) {
        headSteps.push(step);
      } else {
        tailSteps.push(step);
      }
    }
  }

  return {
    base: normalizedBase,
    exponent,
    modulus,
    result: acc,
    totalBits,
    squareCount,
    multiplyCount,
    isElided: shouldElide,
    elidedCount: shouldElide ? totalBits - edgeSteps * 2 : 0,
    headSteps,
    tailSteps,
  };
}

export function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x;
}

export function modInverse(a: bigint, modulus: bigint): bigint {
  if (modulus <= 1n) {
    throw new RangeError('Modulus must be > 1 for modular inverse.');
  }
  let oldR = ((a % modulus) + modulus) % modulus;
  let r = modulus;
  let oldS = 1n;
  let s = 0n;

  while (r !== 0n) {
    const q = oldR / r;
    [oldR, r] = [r, oldR - q * r];
    [oldS, s] = [s, oldS - q * s];
  }

  if (oldR !== 1n) {
    throw new RangeError('Value is not invertible modulo the given modulus.');
  }

  return ((oldS % modulus) + modulus) % modulus;
}

export function isqrt(n: bigint): bigint {
  if (n < 0n) {
    throw new RangeError('Square root of negative BigInt.');
  }
  if (n < 2n) return n;
  let x = 1n << BigInt((bigIntBitLength(n) + 1) >> 1);
  while (true) {
    const next = (x + n / x) >> 1n;
    if (next >= x) return x;
    x = next;
  }
}

export function ceilSqrt(n: bigint): bigint {
  const root = isqrt(n);
  return root * root === n ? root : root + 1n;
}

function getCryptoRandomBytes(byteLength: number): Uint8Array {
  const buf = new Uint8Array(byteLength);
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('Web Crypto getRandomValues is unavailable in this environment.');
  }
  // getRandomValues caps at 65536 bytes per call; chunk safely.
  const MAX_CHUNK = 65536;
  for (let offset = 0; offset < byteLength; offset += MAX_CHUNK) {
    const slice = buf.subarray(offset, Math.min(byteLength, offset + MAX_CHUNK));
    cryptoObj.getRandomValues(slice);
  }
  return buf;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result = (result << 8n) | BigInt(bytes[i]!);
  }
  return result;
}

/**
 * Uniformly samples a cryptographically secure random BigInt in [min, max]
 * inclusive using bit-masked rejection sampling (zero modulo bias).
 */
export function randomBigIntInRange(min: bigint, max: bigint): bigint {
  if (max < min) {
    throw new RangeError('randomBigIntInRange requires max >= min.');
  }
  if (min === max) return min;

  const span = max - min; // inclusive offset in [0, span]
  const bits = bigIntBitLength(span);
  const byteLength = Math.ceil(bits / 8);
  const unusedTopBits = byteLength * 8 - bits;
  const topByteMask = unusedTopBits === 0 ? 0xff : (1 << (8 - unusedTopBits)) - 1;

  while (true) {
    const bytes = getCryptoRandomBytes(byteLength);
    bytes[0] = bytes[0]! & topByteMask;
    const candidate = bytesToBigInt(bytes);
    if (candidate <= span) {
      return min + candidate;
    }
  }
}

function millerRabinWitness(a: bigint, d: bigint, s: number, n: bigint): boolean {
  let x = modPow(a, d, n);
  if (x === 1n || x === n - 1n) {
    return false;
  }
  for (let r = 1; r < s; r++) {
    x = (x * x) % n;
    if (x === n - 1n) {
      return false;
    }
  }
  return true; // composite witness found
}

/**
 * Primality test combining small-prime trial division with deterministic
 * Miller-Rabin (< 2^64) and high-round CSPRNG Miller-Rabin (>= 2^64).
 */
export function isProbablePrime(n: bigint, extraRandomRounds = 24): boolean {
  if (n < 2n) return false;

  for (const p of SMALL_PRIMES) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }

  let d = n - 1n;
  let s = 0;
  while ((d & 1n) === 0n) {
    d >>= 1n;
    s += 1;
  }

  for (const base of DETERMINISTIC_MR_BASES) {
    if (base >= n - 1n) continue;
    if (millerRabinWitness(base, d, s, n)) {
      return false;
    }
  }

  if (n < TWO_POW_64) {
    return true;
  }

  for (let round = 0; round < extraRandomRounds; round++) {
    const base = randomBigIntInRange(2n, n - 2n);
    if (millerRabinWitness(base, d, s, n)) {
      return false;
    }
  }

  return true;
}

/**
 * Checks whether p is a safe prime (p = 2q + 1 where both p and q are prime).
 */
export function isSafePrime(p: bigint): boolean {
  if (p < 5n || (p & 1n) === 0n) return false;
  const q = (p - 1n) >> 1n;
  return isProbablePrime(q) && isProbablePrime(p);
}

/**
 * Encodes a non-negative BigInt as a fixed-length big-endian unsigned byte
 * array, left-padded with zero bytes. Required for canonical HKDF IKM &
 * transcript hashing.
 */
export function bigIntToFixedBytes(value: bigint, byteLength: number): Uint8Array {
  if (value < 0n) {
    throw new RangeError('bigIntToFixedBytes expects a non-negative integer.');
  }
  if (!Number.isInteger(byteLength) || byteLength < 1) {
    throw new RangeError('byteLength must be a positive integer.');
  }

  const out = new Uint8Array(byteLength);
  let remaining = value;
  for (let i = byteLength - 1; i >= 0; i--) {
    out[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  if (remaining !== 0n) {
    throw new RangeError(`Value exceeds fixed width of ${byteLength} bytes.`);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array, uppercase = false): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return uppercase ? hex.toUpperCase() : hex;
}

export function hexToBytes(hex: string): Uint8Array {
  const cleaned = hex.replace(/\s+/g, '');
  if (cleaned.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(cleaned)) {
    throw new Error('Invalid hexadecimal string.');
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function formatBigIntCompact(
  value: bigint,
  maxDigits = 16,
  edgeDigits = 6,
): string {
  const str = value.toString(10);
  if (str.length <= maxDigits) return str;
  return `${str.slice(0, edgeDigits)}…${str.slice(-edgeDigits)} (${bigIntBitLength(value)}b)`;
}

/** Maximum character length accepted before BigInt parsing (blocks paste self-DoS). */
export const MAX_BIGINT_INPUT_CHARS = 700;

export function parseBigIntInput(raw: string): bigint | null {
  const cleaned = raw.replace(/[\s_]/g, '').trim();
  if (!cleaned || cleaned.length > MAX_BIGINT_INPUT_CHARS) return null;
  if (/^0[xX][0-9a-fA-F]+$/.test(cleaned)) {
    return BigInt(cleaned);
  }
  if (/^[0-9]+$/.test(cleaned)) {
    return BigInt(cleaned);
  }
  return null;
}
