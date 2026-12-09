import {
  bigIntBitLength,
  isProbablePrime,
  MAX_BIGINT_INPUT_CHARS,
  modPow,
  parseBigIntInput,
  randomBigIntInRange,
} from './bigintMath';

export type TierId = 'toy' | 'classroom' | 'group14' | 'custom';

export interface DHGroup {
  readonly id: TierId;
  readonly label: string;
  readonly cartridgeCode: string;
  readonly p: bigint;
  readonly q: bigint | null;
  readonly g: bigint;
  /** Exact multiplicative order ord_p(g) when known (or p - 1 upper bound for huge non-safe primes). */
  readonly subgroupOrder: bigint;
  readonly subgroupOrderExact: boolean;
  /** Upper bound in bits for sampled private exponents (e.g. 256 for RFC 3526 §8). */
  readonly exponentMaxBits: number;
  readonly bitLength: number;
  readonly isSafePrime: boolean;
  readonly generatorOrder: 'q' | '2q' | 'exact-small' | 'unknown';
  readonly summary: string;
  readonly warnings: readonly string[];
}

interface VerifiedSafePrimeSeed {
  readonly p: bigint;
  readonly q: bigint;
  readonly g: bigint;
}

/**
 * Verified safe primes p = 2q + 1 in [1000, 2000] (homage to original 2019 range)
 * paired with generators g of exact prime order q (quadratic residues mod p).
 */
export const TOY_SAFE_PRIMES: readonly VerifiedSafePrimeSeed[] = [
  { p: 1019n, q: 509n, g: 4n },
  { p: 1187n, q: 593n, g: 4n },
  { p: 1283n, q: 641n, g: 4n },
  { p: 1307n, q: 653n, g: 4n },
  { p: 1319n, q: 659n, g: 2n },
  { p: 1367n, q: 683n, g: 2n },
  { p: 1439n, q: 719n, g: 2n },
  { p: 1487n, q: 743n, g: 2n },
  { p: 1523n, q: 761n, g: 4n },
  { p: 1619n, q: 809n, g: 4n },
  { p: 1823n, q: 911n, g: 2n },
  { p: 1907n, q: 953n, g: 4n },
];

/**
 * Verified 32-bit safe primes p = 2q + 1 (p ≡ 7 mod 8), so g = 2 has exact
 * prime order q. BSGS takes ~sqrt(q) ≈ 34,000–46,000 steps.
 */
export const CLASSROOM_SAFE_PRIMES: readonly VerifiedSafePrimeSeed[] = [
  { p: 2315100023n, q: 1157550011n, g: 2n },
  { p: 2684355383n, q: 1342177691n, g: 2n },
  { p: 2971215623n, q: 1485607811n, g: 2n },
  { p: 3141594383n, q: 1570797191n, g: 2n },
  { p: 3491820623n, q: 1745910311n, g: 2n },
  { p: 3765436079n, q: 1882718039n, g: 2n },
  { p: 3987655103n, q: 1993827551n, g: 2n },
  { p: 4194304007n, q: 2097152003n, g: 2n },
];

/**
 * RFC 3526 Section 3 — 2048-bit MODP Group (Group 14).
 * Safe prime p = 2q + 1 with p ≡ 7 (mod 8); g = 2 generates the order-q subgroup.
 */
export const RFC_3526_GROUP_14_HEX =
  'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1' +
  '29024E088A67CC74020BBEA63B139B22514A08798E3404DD' +
  'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245' +
  'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED' +
  'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D' +
  'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F' +
  '83655D23DCA3AD961C62F356208552BB9ED529077096966D' +
  '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B' +
  'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9' +
  'DE2BCBF6955817183995497CEA956AE515D2261898FA0510' +
  '15728E5A8AACAA68FFFFFFFFFFFFFFFF';

const GROUP_14_P = BigInt(`0x${RFC_3526_GROUP_14_HEX}`);
const GROUP_14_Q = (GROUP_14_P - 1n) >> 1n;

export const RFC_3526_GROUP_14: DHGroup = {
  id: 'group14',
  label: 'RFC 3526 Group 14',
  cartridgeCode: 'MODP-2048',
  p: GROUP_14_P,
  q: GROUP_14_Q,
  g: 2n,
  subgroupOrder: GROUP_14_Q,
  subgroupOrderExact: true,
  exponentMaxBits: 256, // RFC 3526 §8 ephemeral exponent cap
  bitLength: 2048,
  isSafePrime: true,
  generatorOrder: 'q',
  summary:
    'Standard 2048-bit safe prime (order-q subgroup, 256-bit RFC 3526 §8 exponent, ~112-bit NFS security).',
  warnings: [],
};

function seedToGroup(
  tier: 'toy' | 'classroom',
  seed: VerifiedSafePrimeSeed,
): DHGroup {
  const bitLength = bigIntBitLength(seed.p);
  const orderBits = bigIntBitLength(seed.q - 1n);
  if (tier === 'toy') {
    return {
      id: 'toy',
      label: 'Toy 11-bit',
      cartridgeCode: 'TOY-11B',
      p: seed.p,
      q: seed.q,
      g: seed.g,
      subgroupOrder: seed.q,
      subgroupOrderExact: true,
      exponentMaxBits: orderBits,
      bitLength,
      isSafePrime: true,
      generatorOrder: 'q',
      summary: '1000–2000 safe prime (original 2019 scale). Eve cracks in milliseconds.',
      warnings: ['Educational toy modulus: discrete log is solvable immediately via BSGS.'],
    };
  }
  return {
    id: 'classroom',
    label: 'Classroom 32-bit',
    cartridgeCode: 'LAB-32B',
    p: seed.p,
    q: seed.q,
    g: seed.g,
    subgroupOrder: seed.q,
    subgroupOrderExact: true,
    exponentMaxBits: orderBits,
    bitLength,
    isSafePrime: true,
    generatorOrder: 'q',
    summary: '32-bit safe prime (order-q subgroup). Eve cracks via ~40k BSGS steps.',
    warnings: ['32-bit modulus: Baby-step Giant-step cracks this inside a browser Web Worker.'],
  };
}

export function pickGroupForTier(
  tier: Exclude<TierId, 'custom'>,
  excludeP?: bigint,
): DHGroup {
  if (tier === 'group14') {
    return RFC_3526_GROUP_14;
  }
  const pool = tier === 'toy' ? TOY_SAFE_PRIMES : CLASSROOM_SAFE_PRIMES;
  const candidates =
    excludeP !== undefined && pool.length > 1
      ? pool.filter((item) => item.p !== excludeP)
      : pool;
  const idx = Number(randomBigIntInRange(0n, BigInt(candidates.length - 1)));
  return seedToGroup(tier, candidates[idx]!);
}

/**
 * Computes exact multiplicative order ord_p(g) for prime p <= 10^10 by
 * trial-factoring p - 1 (instantaneous: sqrt(10^10) = 10^5).
 */
function computeExactOrderSmallPrime(g: bigint, p: bigint): bigint {
  let n = p - 1n;
  const primeFactors: bigint[] = [];
  if (n % 2n === 0n) {
    primeFactors.push(2n);
    while (n % 2n === 0n) n >>= 1n;
  }
  for (let d = 3n; d * d <= n; d += 2n) {
    if (n % d === 0n) {
      primeFactors.push(d);
      while (n % d === 0n) n /= d;
    }
  }
  if (n > 1n) primeFactors.push(n);

  let order = p - 1n;
  for (const factor of primeFactors) {
    while (order % factor === 0n && modPow(g, order / factor, p) === 1n) {
      order /= factor;
    }
  }
  return order;
}

export interface CustomParamValidation {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly warnings: readonly string[];
  readonly group: DHGroup | null;
}

const MAX_CUSTOM_BITS = 2048;
const SMALL_FACTOR_LIMIT = 10_000_000_000n;

export function validateCustomParams(
  pInput: string,
  gInput: string,
): CustomParamValidation {
  const errors: string[] = [];
  const warnings: string[] = [];

  const pClean = pInput.replace(/[\s_]/g, '').trim();
  const gClean = gInput.replace(/[\s_]/g, '').trim();

  if (pClean.length > MAX_BIGINT_INPUT_CHARS) {
    errors.push(`Modulus input exceeds ${MAX_BIGINT_INPUT_CHARS} characters (max 2048-bit integer).`);
  }
  if (gClean.length > MAX_BIGINT_INPUT_CHARS) {
    errors.push(`Generator input exceeds ${MAX_BIGINT_INPUT_CHARS} characters.`);
  }
  if (errors.length > 0) {
    return { valid: false, errors, warnings, group: null };
  }

  const p = parseBigIntInput(pClean);
  const g = parseBigIntInput(gClean);

  if (p === null) {
    errors.push('Modulus p must be a non-negative decimal or 0x-hex integer.');
  }
  if (g === null) {
    errors.push('Generator g must be a non-negative decimal or 0x-hex integer.');
  }
  if (errors.length > 0 || p === null || g === null) {
    return { valid: false, errors, warnings, group: null };
  }

  // Fast-path for the standardized RFC 3526 Group 14 constant (avoids ~0.6s main-thread MR check)
  if (p === GROUP_14_P && g === 2n) {
    return {
      valid: true,
      errors: [],
      warnings: [],
      group: { ...RFC_3526_GROUP_14, id: 'custom', label: 'Custom RFC 3526 (2048-bit)' },
    };
  }

  const bitLength = bigIntBitLength(p);
  if (p < 11n) {
    errors.push('Modulus p must be at least 11 so valid private exponents exist.');
  }
  if (bitLength > MAX_CUSTOM_BITS) {
    errors.push(`Modulus p exceeds the ${MAX_CUSTOM_BITS}-bit browser workbench limit.`);
  }
  if (g < 2n || g >= p - 1n) {
    errors.push('Generator g must satisfy 2 ≤ g ≤ p − 2 (1 and p − 1 form trivial subgroups).');
  }

  if (errors.length > 0) {
    return { valid: false, errors, warnings, group: null };
  }

  if (!isProbablePrime(p)) {
    errors.push('Modulus p is composite. Diffie-Hellman requires a prime modulus p.');
    return { valid: false, errors, warnings, group: null };
  }

  const qCandidate = (p - 1n) >> 1n;
  const safe = isProbablePrime(qCandidate);
  let generatorOrder: DHGroup['generatorOrder'] = 'unknown';
  let subgroupOrder: bigint = p - 1n;
  let subgroupOrderExact = false;

  if (safe) {
    const gPow2 = modPow(g, 2n, p);
    const gPowQ = modPow(g, qCandidate, p);
    if (gPow2 === 1n) {
      errors.push('Generator g has order 2 (trivial small subgroup). Pick another g.');
      return { valid: false, errors, warnings, group: null };
    }
    if (gPowQ === 1n) {
      generatorOrder = 'q';
      subgroupOrder = qCandidate;
      subgroupOrderExact = true;
    } else {
      generatorOrder = '2q';
      subgroupOrder = p - 1n; // exact order = 2q
      subgroupOrderExact = true;
      warnings.push(
        'g is a primitive root (order 2q = p − 1). Modern DH prefers the order-q subgroup (e.g. g² mod p) to avoid leaking the 1-bit parity of private exponents via the Legendre symbol. Peer subgroup check (Y^q ≡ 1) is skipped in order-2q mode.',
      );
    }
  } else {
    if (p <= SMALL_FACTOR_LIMIT) {
      const exactOrd = computeExactOrderSmallPrime(g, p);
      subgroupOrder = exactOrd;
      subgroupOrderExact = true;
      generatorOrder = 'exact-small';
      if (exactOrd < 4n) {
        errors.push(`Generator g has trivial subgroup order ${exactOrd.toString(10)}. Pick another g.`);
        return { valid: false, errors, warnings, group: null };
      }
      warnings.push(
        `p is prime, but not a safe prime ((p − 1)/2 is composite). Computed exact ord_p(g) = ${exactOrd.toString(10)}; peer keys only verify range 2 ≤ Y ≤ p − 2 (no prime-order-q subgroup check).`,
      );
    } else {
      warnings.push(
        'p is prime, but not a safe prime ((p − 1)/2 is composite). Small subgroups may exist and exact ord_p(g) is unknown; peer validation only checks 2 ≤ Y ≤ p − 2.',
      );
    }
  }

  const maxOrderBits = bigIntBitLength(subgroupOrder > 2n ? subgroupOrder - 1n : 2n);
  const exponentMaxBits = bitLength >= 1024 ? Math.min(256, maxOrderBits) : maxOrderBits;

  if (bitLength < 33 || (subgroupOrderExact && bigIntBitLength(subgroupOrder) <= 38)) {
    warnings.push(
      `Subgroup order is ${bigIntBitLength(subgroupOrder)}-bit — Eve can solve the discrete log directly via Baby-step Giant-step.`,
    );
  } else if (bitLength < 2048) {
    warnings.push(
      `At ${bitLength} bits, modulus is below modern 2048-bit MODP security standards.`,
    );
  }

  return {
    valid: true,
    errors: [],
    warnings,
    group: {
      id: 'custom',
      label: `Custom ${bitLength}-bit`,
      cartridgeCode: `CUST-${bitLength}B`,
      p,
      q: safe ? qCandidate : null,
      g,
      subgroupOrder,
      subgroupOrderExact,
      exponentMaxBits,
      bitLength,
      isSafePrime: safe,
      generatorOrder,
      summary: safe
        ? `Custom ${bitLength}-bit safe prime (${generatorOrder === 'q' ? 'order-q subgroup' : 'order-2q primitive root'}).`
        : subgroupOrderExact
          ? `Custom ${bitLength}-bit non-safe prime (exact ord_p(g) = ${subgroupOrder.toString(10)}).`
          : `Custom ${bitLength}-bit non-safe prime.`,
      warnings,
    },
  };
}

/**
 * Generates an unbiased CSPRNG secret exponent for the active DH group.
 * Samples within [2, subgroupOrder - 1] (capped at 256 bits for >=1024-bit
 * moduli per RFC 3526 §8).
 */
export function generatePrivateExponent(group: DHGroup): bigint {
  const upperBound = group.subgroupOrder - 1n;

  if (upperBound < 2n) {
    throw new RangeError('Group subgroup order is too small to sample a secret exponent.');
  }

  const maxForLargeGroup = (1n << BigInt(group.exponentMaxBits)) - 1n;
  const effectiveUpper =
    group.bitLength >= 1024 && upperBound > maxForLargeGroup
      ? maxForLargeGroup
      : upperBound;

  return randomBigIntInRange(2n, effectiveUpper);
}

export interface PeerKeyValidation {
  readonly valid: boolean;
  readonly checkedSubgroup: boolean;
  readonly code: 'ok' | 'out-of-range' | 'trivial-order' | 'outside-subgroup';
  readonly reason: string;
}

/**
 * Validates a received peer public key Y against small-subgroup confinement
 * and out-of-range attacks:
 *   1. Always checks 2 <= Y <= p - 2 (rejects 0, 1, p - 1, >= p)
 *   2. For safe-prime order-q groups: additionally enforces Y^q ≡ 1 (mod p)
 */
export function validatePeerPublicKey(
  peerPublic: bigint,
  group: DHGroup,
): PeerKeyValidation {
  if (peerPublic <= 0n || peerPublic >= group.p) {
    return {
      valid: false,
      checkedSubgroup: false,
      code: 'out-of-range',
      reason: 'Rejected Y outside [1, p − 1].',
    };
  }
  if (peerPublic === 1n) {
    return {
      valid: false,
      checkedSubgroup: false,
      code: 'trivial-order',
      reason: 'Rejected Y = 1: trivial identity confinement attack (shared secret forced to 1).',
    };
  }
  if (peerPublic === group.p - 1n) {
    return {
      valid: false,
      checkedSubgroup: false,
      code: 'trivial-order',
      reason:
        'Rejected Y = p − 1: order-2 small-subgroup confinement attack! Shared secret would collapse to {1, p − 1}.',
    };
  }
  if (group.isSafePrime && group.q !== null && group.generatorOrder === 'q') {
    const subgroupCheck = modPow(peerPublic, group.q, group.p);
    if (subgroupCheck !== 1n) {
      return {
        valid: false,
        checkedSubgroup: true,
        code: 'outside-subgroup',
        reason:
          'Rejected Y: failed subgroup check Y^q ≡ 1 (mod p). Peer key lies outside the prime-order-q subgroup.',
      };
    }
    return {
      valid: true,
      checkedSubgroup: true,
      code: 'ok',
      reason: 'Verified 2 ≤ Y ≤ p − 2 and Y^q ≡ 1 (mod p).',
    };
  }

  return {
    valid: true,
    checkedSubgroup: false,
    code: 'ok',
    reason: 'Verified range 2 ≤ Y ≤ p − 2 (order-q subgroup check unavailable for this custom group).',
  };
}
