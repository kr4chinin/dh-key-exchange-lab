import {
  bigIntBitLength,
  ceilSqrt,
  modInverse,
  modPow,
} from './bigintMath';

export interface BsgsProgress {
  readonly phase: 'baby' | 'giant';
  readonly stepsDone: number;
  readonly estimatedMaxSteps: number;
  readonly opsPerSec: number;
}

export interface BsgsSuccess {
  readonly status: 'cracked';
  readonly exponent: bigint;
  readonly serverExponent?: bigint;
  readonly stepsDone: number;
  readonly elapsedMs: number;
  readonly opsPerSec: number;
  readonly tableSize: number;
}

export interface BsgsInfeasible {
  readonly status: 'infeasible';
  readonly bitLength: number;
  readonly groupOrderBits: number;
  readonly exponentMaxBits: number;
  readonly measuredOpsPerSec: number;
  readonly genericBoundLabel: string;
  readonly genericBsgsStepsText: string;
  readonly genericBsgsEtaText: string;
  readonly nfsNote: string;
}

export interface BsgsNotFound {
  readonly status: 'not-found';
  readonly stepsDone: number;
  readonly elapsedMs: number;
}

export type BsgsResult = BsgsSuccess | BsgsInfeasible | BsgsNotFound;

/**
 * Maximum search-space bit length we actually solve via BSGS in the browser.
 * At 32-bit safe primes, q is 31 bits (sqrt(q) <= 46,341 steps). Anything above
 * 38 bits switches to benchmarked complexity estimation.
 */
export const MAX_SOLVABLE_ORDER_BITS = 38;

/**
 * Pure Baby-step Giant-step discrete logarithm solver.
 * Finds x in [0, order - 1] such that g^x ≡ targetY (mod p).
 */
export function solveBsgs(params: {
  readonly p: bigint;
  readonly g: bigint;
  readonly targetY: bigint;
  readonly order: bigint;
  readonly chunkSize?: number;
  readonly onProgress?: (progress: BsgsProgress) => void;
}): BsgsSuccess | BsgsNotFound {
  const { p, g, targetY, order, chunkSize = 4096, onProgress } = params;

  if (bigIntBitLength(order) > MAX_SOLVABLE_ORDER_BITS) {
    throw new RangeError(
      `Order bit length (${bigIntBitLength(order)}) exceeds MAX_SOLVABLE_ORDER_BITS (${MAX_SOLVABLE_ORDER_BITS}).`,
    );
  }

  const startMs = performance.now();
  const normalizedTarget = ((targetY % p) + p) % p;
  const normalizedG = ((g % p) + p) % p;

  const mBig = ceilSqrt(order);
  const m = Number(mBig);
  const estimatedMaxSteps = m * 2;

  const babySteps = new Map<bigint, number>();
  let current = 1n;

  for (let j = 0; j < m; j++) {
    if (!babySteps.has(current)) {
      babySteps.set(current, j);
    }
    current = (current * normalizedG) % p;

    if (j > 0 && j % chunkSize === 0) {
      const elapsedSec = Math.max((performance.now() - startMs) / 1000, 0.001);
      onProgress?.({
        phase: 'baby',
        stepsDone: j,
        estimatedMaxSteps,
        opsPerSec: Math.round(j / elapsedSec),
      });
    }
  }

  const invG = modInverse(normalizedG, p);
  const giantFactor = modPow(invG, mBig, p);
  let gamma = normalizedTarget;

  for (let i = 0; i <= m; i++) {
    const matchJ = babySteps.get(gamma);
    if (matchJ !== undefined) {
      const exponent = BigInt(i) * mBig + BigInt(matchJ);
      if (exponent < order && modPow(normalizedG, exponent, p) === normalizedTarget) {
        const elapsedMs = Math.max(0.1, performance.now() - startMs);
        const stepsDone = m + i + 1;
        return {
          status: 'cracked',
          exponent,
          stepsDone,
          elapsedMs,
          opsPerSec: Math.round((stepsDone / elapsedMs) * 1000),
          tableSize: babySteps.size,
        };
      }
    }
    gamma = (gamma * giantFactor) % p;

    if (i > 0 && i % chunkSize === 0) {
      const stepsDone = m + i;
      const elapsedSec = Math.max((performance.now() - startMs) / 1000, 0.001);
      onProgress?.({
        phase: 'giant',
        stepsDone,
        estimatedMaxSteps,
        opsPerSec: Math.round(stepsDone / elapsedSec),
      });
    }
  }

  return {
    status: 'not-found',
    stepsDone: m * 2,
    elapsedMs: Math.max(0.1, performance.now() - startMs),
  };
}

/**
 * Benchmarks real modular-multiplication throughput at the active modulus width
 * and computes an honest generic attack ETA using the tighter of:
 *   - full subgroup sqrt(order), OR
 *   - short-exponent interval bound sqrt(2^exponentMaxBits) (e.g. 2^128 for
 *     RFC 3526 §8 256-bit exponents!),
 * alongside the subexponential Number Field Sieve (NFS) bottleneck (~112-bit).
 */
export function estimateInfeasibleBsgs(
  p: bigint,
  g: bigint,
  order: bigint,
  exponentMaxBits?: number,
  sampleDurationMs = 160,
): BsgsInfeasible {
  const bitLength = bigIntBitLength(p);
  const groupOrderBits = bigIntBitLength(order);
  const effectiveExpBits =
    exponentMaxBits !== undefined
      ? Math.min(exponentMaxBits, groupOrderBits)
      : groupOrderBits;
  const usesShortExponentBound = effectiveExpBits < groupOrderBits;

  const start = performance.now();
  let ops = 0;
  let acc = g % p;
  const multiplier = (g * g + 1n) % p || 3n;

  while (performance.now() - start < sampleDurationMs || ops < 200) {
    for (let k = 0; k < 200; k++) {
      acc = (acc * multiplier) % p;
    }
    ops += 200;
  }
  if (acc < 0n) ops -= 1;

  const elapsedSec = Math.max((performance.now() - start) / 1000, 0.001);
  const measuredOpsPerSec = Math.max(1, Math.round(ops / elapsedSec));

  // Tighter generic sqrt bound: sqrt(2^effectiveExpBits) = 2^(effectiveExpBits / 2)
  const genericSecurityBits = effectiveExpBits / 2;
  const log10Steps = genericSecurityBits * Math.LOG10E * Math.LN2;
  const secondsPerYear = 31_557_600;
  const log10Years =
    log10Steps - Math.log10(measuredOpsPerSec) - Math.log10(secondsPerYear);

  const genericBoundLabel = usesShortExponentBound
    ? `Interval BSGS / Pollard-kangaroo (known ${effectiveExpBits}-bit exponent)`
    : `Generic √ord(g) BSGS (${groupOrderBits}-bit subgroup)`;

  const genericBsgsStepsText =
    log10Steps >= 12
      ? `~10^${Math.round(log10Steps)} steps (2^${genericSecurityBits.toFixed(0)})`
      : `~${Math.round(10 ** log10Steps).toLocaleString()} steps`;

  let genericBsgsEtaText: string;
  if (log10Years < 0) {
    const secs = 10 ** (log10Steps - Math.log10(measuredOpsPerSec));
    genericBsgsEtaText =
      secs < 60
        ? `~${secs.toFixed(1)} seconds`
        : secs < 3600
          ? `~${(secs / 60).toFixed(1)} minutes`
          : secs < 86400
            ? `~${(secs / 3600).toFixed(1)} hours`
            : `~${(secs / 86400).toFixed(1)} days`;
  } else if (log10Years < 9) {
    genericBsgsEtaText = `~${Math.round(10 ** log10Years).toLocaleString()} years`;
  } else {
    genericBsgsEtaText = `~10^${Math.round(log10Years)} years (vs 1.38×10^10 yr universe age)`;
  }

  const nfsNote =
    bitLength >= 2048
      ? `Effective security bottleneck: subexponential Number Field Sieve (NFS) rates 2048-bit MODP at ~112-bit security (below the 2^${genericSecurityBits.toFixed(0)} generic bound for a ${effectiveExpBits}-bit RFC 3526 §8 exponent, and far below full √q ≈ 2^${(groupOrderBits / 2).toFixed(0)}). Still infeasible for classical hardware.`
      : 'Note: For prime fields, subexponential index-calculus / NFS attacks outperform generic square-root algorithms as bit-length grows; 2048+ bits is required for ~112-bit security.';

  return {
    status: 'infeasible',
    bitLength,
    groupOrderBits,
    exponentMaxBits: effectiveExpBits,
    measuredOpsPerSec,
    genericBoundLabel,
    genericBsgsStepsText,
    genericBsgsEtaText,
    nfsNote,
  };
}
