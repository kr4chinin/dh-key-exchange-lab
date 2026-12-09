import { describe, expect, it } from 'vitest';
import {
  bigIntBitLength,
  bigIntToFixedBytes,
  isProbablePrime,
  isSafePrime,
  modInverse,
  modPow,
  modPowTrace,
  randomBigIntInRange,
} from './bigintMath';
import {
  CLASSROOM_SAFE_PRIMES,
  generatePrivateExponent,
  RFC_3526_GROUP_14,
  TOY_SAFE_PRIMES,
  validateCustomParams,
  validatePeerPublicKey,
} from './groups';
import {
  bruteForceCaesar,
  buildFrameAad,
  caesarShift,
  computeTranscriptHash,
  decryptAesGcm,
  deriveSessionMaterial,
  encryptAesGcm,
  flipHexByte,
  SAS_WORDLIST,
} from './sessionCrypto';
import { estimateInfeasibleBsgs, solveBsgs } from './bsgs';
import { mixPigments } from './pigment';

describe('bigintMath', () => {
  it('computes modPow accurately across small and 2048-bit integers', () => {
    expect(modPow(2n, 10n, 1000n)).toBe(24n);
    expect(modPow(5n, 0n, 23n)).toBe(1n);
    expect(modPow(-3n, 3n, 11n)).toBe(6n);
    expect(modPow(2n, RFC_3526_GROUP_14.q!, RFC_3526_GROUP_14.p)).toBe(1n);
  });

  it('produces exact modPowTrace matching modPow and elides large exponents', () => {
    const small = modPowTrace(4n, 373n, 1019n);
    expect(small.result).toBe(modPow(4n, 373n, 1019n));
    expect(small.isElided).toBe(false);
    expect(small.headSteps.length).toBe(small.totalBits);

    const largeExp = (1n << 120n) + 123456789n;
    const large = modPowTrace(2n, largeExp, RFC_3526_GROUP_14.p, 40, 8);
    expect(large.result).toBe(modPow(2n, largeExp, RFC_3526_GROUP_14.p));
    expect(large.isElided).toBe(true);
    expect(large.headSteps.length).toBe(8);
    expect(large.tailSteps.length).toBe(8);
    expect(large.elidedCount).toBe(large.totalBits - 16);
  });

  it('computes modular inverse and tests primality / safe primes', () => {
    expect(modInverse(3n, 11n)).toBe(4n);
    expect((modInverse(17n, 1019n) * 17n) % 1019n).toBe(1n);
    expect(isProbablePrime(1019n)).toBe(true);
    expect(isProbablePrime(1021n)).toBe(true);
    expect(isProbablePrime(561n)).toBe(false); // Carmichael number
    expect(isProbablePrime(341550071728321n)).toBe(false); // Strong pseudoprime to bases <= 17
    expect(isSafePrime(5n)).toBe(true);
    expect(isSafePrime(1019n)).toBe(true);
    expect(isSafePrime(1021n)).toBe(false);
  });

  it('rejects oversized inputs to prevent paste self-DoS', () => {
    expect(validateCustomParams('9'.repeat(800), '2').valid).toBe(false);
  });

  it('samples unbiased CSPRNG integers strictly within [min, max]', () => {
    for (let i = 0; i < 64; i++) {
      const val = randomBigIntInRange(2n, 508n);
      expect(val >= 2n && val <= 508n).toBe(true);
    }
  });

  it('encodes fixed-length big-endian bytes with leading zero padding', () => {
    const padded = bigIntToFixedBytes(0x0102n, 4);
    expect(Array.from(padded)).toEqual([0, 0, 1, 2]);
    expect(() => bigIntToFixedBytes(0x10000n, 2)).toThrow();
  });
});

describe('DH safe-prime groups and subgroup validation', () => {
  it('verifies every Toy and Classroom safe prime has exact order-q generator', () => {
    for (const seed of [...TOY_SAFE_PRIMES, ...CLASSROOM_SAFE_PRIMES]) {
      expect(seed.p).toBe(2n * seed.q + 1n);
      expect(isSafePrime(seed.p)).toBe(true);
      expect(modPow(seed.g, 2n, seed.p)).not.toBe(1n);
      expect(modPow(seed.g, seed.q, seed.p)).toBe(1n);
    }
  });

  it('verifies RFC 3526 Group 14 (2048-bit) properties', () => {
    expect(bigIntBitLength(RFC_3526_GROUP_14.p)).toBe(2048);
    expect(RFC_3526_GROUP_14.p % 8n).toBe(7n);
    expect(modPow(2n, RFC_3526_GROUP_14.q!, RFC_3526_GROUP_14.p)).toBe(1n);
    expect(modPow(2n, 2n, RFC_3526_GROUP_14.p)).not.toBe(1n);
  });

  it('performs full DH key agreement on Group 14 and rejects small-subgroup traps', () => {
    const a = generatePrivateExponent(RFC_3526_GROUP_14);
    const b = generatePrivateExponent(RFC_3526_GROUP_14);
    const A = modPow(RFC_3526_GROUP_14.g, a, RFC_3526_GROUP_14.p);
    const B = modPow(RFC_3526_GROUP_14.g, b, RFC_3526_GROUP_14.p);

    expect(validatePeerPublicKey(A, RFC_3526_GROUP_14).valid).toBe(true);
    expect(validatePeerPublicKey(B, RFC_3526_GROUP_14).valid).toBe(true);

    const sClient = modPow(B, a, RFC_3526_GROUP_14.p);
    const sServer = modPow(A, b, RFC_3526_GROUP_14.p);
    expect(sClient).toBe(sServer);

    // Reject Y = 1 and Y = p - 1 confinement traps
    const trap1 = validatePeerPublicKey(1n, RFC_3526_GROUP_14);
    expect(trap1.valid).toBe(false);
    expect(trap1.code).toBe('trivial-order');

    const trapPMinus1 = validatePeerPublicKey(
      RFC_3526_GROUP_14.p - 1n,
      RFC_3526_GROUP_14,
    );
    expect(trapPMinus1.valid).toBe(false);
    expect(trapPMinus1.code).toBe('trivial-order');

    // Reject a quadratic non-residue outside the order-q subgroup (e.g. -2 mod p when p ≡ 7 mod 8 -> (-2)^q ≡ -1)
    const nonResidue = RFC_3526_GROUP_14.p - 2n;
    const nrCheck = validatePeerPublicKey(nonResidue, RFC_3526_GROUP_14);
    expect(nrCheck.valid).toBe(false);
    expect(nrCheck.code).toBe('outside-subgroup');
  });

  it('validates custom params, computes exact subgroupOrder, and flags primitive-root parity leak', () => {
    // p = 1019 (safe prime), g = 2 is a primitive root (order 2q = 1018, not order q = 509)
    const primRoot = validateCustomParams('1019', '2');
    expect(primRoot.valid).toBe(true);
    expect(primRoot.group?.generatorOrder).toBe('2q');
    expect(primRoot.group?.subgroupOrder).toBe(1018n);
    expect(primRoot.warnings.some((w) => w.includes('Legendre'))).toBe(true);

    // Regression test for C1: BSGS must recover a > q when generatorOrder === '2q'
    const secretAboveQ = 800n;
    const pubA = modPow(primRoot.group!.g, secretAboveQ, primRoot.group!.p);
    const solved = solveBsgs({
      p: primRoot.group!.p,
      g: primRoot.group!.g,
      targetY: pubA,
      order: primRoot.group!.subgroupOrder,
    });
    expect(solved.status).toBe('cracked');
    if (solved.status === 'cracked') {
      expect(solved.exponent).toBe(secretAboveQ);
    }

    // Peer validation on 2q group must mark checkedSubgroup = false
    const peerCheck = validatePeerPublicKey(pubA, primRoot.group!);
    expect(peerCheck.valid).toBe(true);
    expect(peerCheck.checkedSubgroup).toBe(false);

    // Non-safe prime p = 1021, g = 10 computes exact ord_1021(10)
    const nonSafe = validateCustomParams('1021', '10');
    expect(nonSafe.valid).toBe(true);
    expect(nonSafe.group?.subgroupOrderExact).toBe(true);
    expect(modPow(10n, nonSafe.group!.subgroupOrder, 1021n)).toBe(1n);

    // Composite modulus rejected
    const comp = validateCustomParams('1001', '2');
    expect(comp.valid).toBe(false);
  });
});

describe('HKDF + direction-separated AES-256-GCM + SAS + Caesar', () => {
  it('has exactly 256 unique SAS words', () => {
    expect(SAS_WORDLIST.length).toBe(256);
    expect(new Set(SAS_WORDLIST).size).toBe(256);
  });

  it('derives matching keys & SAS on clean handshake, and rejects tampering or direction reflection', async () => {
    const group = validateCustomParams('1319', '2').group!;
    const a = 211n;
    const b = 487n;
    const A = modPow(group.g, a, group.p);
    const B = modPow(group.g, b, group.p);
    const s = modPow(B, a, group.p);

    const clientMat = await deriveSessionMaterial(s, group, A, B);
    const serverMat = await deriveSessionMaterial(s, group, A, B);
    expect(clientMat.sasHex).toBe(serverMat.sasHex);
    expect(clientMat.sasWords).toEqual(serverMat.sasWords);
    expect(clientMat.sasIdenticon).toEqual(serverMat.sasIdenticon);

    const aad = buildFrameAad(1, 'client', 1);
    const frame = await encryptAesGcm(
      clientMat.clientToServerKey,
      'Привет, Diffie-Hellman! 🔐',
      aad,
    );

    const ok = await decryptAesGcm(
      serverMat.clientToServerKey,
      frame.ivHex,
      frame.ciphertextHex,
      frame.tagHex,
      aad,
    );
    expect(ok).toEqual({ ok: true, plaintext: 'Привет, Diffie-Hellman! 🔐' });

    // Direction reflection (trying to decrypt C->S frame with S->C key) MUST fail!
    const reflected = await decryptAesGcm(
      serverMat.serverToClientKey,
      frame.ivHex,
      frame.ciphertextHex,
      frame.tagHex,
      aad,
    );
    expect(reflected.ok).toBe(false);

    // Single-byte ciphertext tamper MUST fail GCM authentication!
    const tamperedCt = flipHexByte(frame.ciphertextHex, 0);
    const badCt = await decryptAesGcm(
      serverMat.clientToServerKey,
      frame.ivHex,
      tamperedCt,
      frame.tagHex,
      aad,
    );
    expect(badCt.ok).toBe(false);

    // Single-byte auth tag tamper MUST fail!
    const tamperedTag = flipHexByte(frame.tagHex, 3);
    const badTag = await decryptAesGcm(
      serverMat.clientToServerKey,
      frame.ivHex,
      frame.ciphertextHex,
      tamperedTag,
      aad,
    );
    expect(badTag.ok).toBe(false);

    // Forged AAD sequence number MUST fail!
    const badAad = await decryptAesGcm(
      serverMat.clientToServerKey,
      frame.ivHex,
      frame.ciphertextHex,
      frame.tagHex,
      buildFrameAad(1, 'client', 2),
    );
    expect(badAad.ok).toBe(false);
  });

  it('produces diverging transcript hashes and SAS fingerprints under MitM', async () => {
    const group = validateCustomParams('1319', '2').group!;
    const a = 173n;
    const b = 389n;
    const mC = 251n;
    const mS = 419n;

    const A = modPow(group.g, a, group.p);
    const B = modPow(group.g, b, group.p);
    const MC = modPow(group.g, mC, group.p);
    const MS = modPow(group.g, mS, group.p);

    const sCM = modPow(MC, a, group.p);
    const sMS = modPow(MS, b, group.p);

    const hClient = await computeTranscriptHash(group.p, group.g, A, MC);
    const hServer = await computeTranscriptHash(group.p, group.g, MS, B);
    expect(hClient).not.toEqual(hServer);

    const clientMat = await deriveSessionMaterial(sCM, group, A, MC);
    const serverMat = await deriveSessionMaterial(sMS, group, MS, B);
    expect(clientMat.sasHex).not.toBe(serverMat.sasHex);
  });

  it('round-trips Caesar shift, brute-forces English text to rank #1, and flags letterless strings', () => {
    const plain = 'Meet me at the laboratory bench at midnight';
    const cipher = caesarShift(plain, 17);
    expect(caesarShift(cipher, -17)).toBe(plain);

    const ranked = bruteForceCaesar(cipher);
    expect(ranked.hasAsciiLetters).toBe(true);
    expect(ranked.candidates[0]?.shift).toBe(17);
    expect(ranked.candidates[0]?.candidatePlaintext).toBe(plain);

    const noLetters = bruteForceCaesar('12345 — 🔐!');
    expect(noLetters.hasAsciiLetters).toBe(false);
  });
});

describe('BSGS cryptanalysis & commutative pigments', () => {
  it('cracks Toy 11-bit discrete log instantaneously via BSGS', () => {
    const seed = TOY_SAFE_PRIMES[4]!; // p=1319, q=659, g=2
    const secretA = 417n;
    const pubA = modPow(seed.g, secretA, seed.p);

    const solved = solveBsgs({
      p: seed.p,
      g: seed.g,
      targetY: pubA,
      order: seed.q,
    });

    expect(solved?.status).toBe('cracked');
    if (solved?.status === 'cracked') {
      expect(solved.exponent).toBe(secretA);
    }
  });

  it('estimates infeasibility honestly using Group 14 256-bit RFC 3526 §8 exponent bound + NFS note', () => {
    const est = estimateInfeasibleBsgs(
      RFC_3526_GROUP_14.p,
      RFC_3526_GROUP_14.g,
      RFC_3526_GROUP_14.subgroupOrder,
      RFC_3526_GROUP_14.exponentMaxBits,
      40,
    );
    expect(est.status).toBe('infeasible');
    expect(est.bitLength).toBe(2048);
    expect(est.exponentMaxBits).toBe(256);
    expect(est.genericBsgsStepsText).toContain('2^128');
    expect(est.measuredOpsPerSec).toBeGreaterThan(0);
    expect(est.nfsNote).toContain('Number Field Sieve');
  });

  it('mixes pigments commutatively regardless of order', () => {
    const base = { r: 235, g: 196, b: 84 };
    const a = { r: 58, g: 132, b: 198 };
    const b = { r: 196, g: 76, b: 68 };
    expect(mixPigments([base, a, b])).toEqual(mixPigments([base, b, a]));
  });
});
