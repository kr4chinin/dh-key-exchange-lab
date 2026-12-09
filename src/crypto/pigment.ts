/**
 * Commutative pigment-mixing visual model for the wire's integrated intuition bar.
 *
 * Notice: Because pigment mixing is an order-independent commutative operation
 * (mix(base, a, b) === mix(base, b, a)), Client and Server visibly converge to
 * the exact same swatch when the wire is clean — and diverge visibly under Mallory.
 */

export interface RgbColor {
  readonly r: number;
  readonly g: number;
  readonly b: number;
}

// Curated harmonious pigment swatches (high readability on both light bench & dark CRT/rack)
const BASE_SWATCHES: readonly RgbColor[] = [
  { r: 235, g: 196, b: 84 },  // Cadmium ochre
  { r: 224, g: 184, b: 92 },  // Naples yellow
  { r: 214, g: 192, b: 112 }, // Warm flax
];

const CLIENT_SECRET_SWATCHES: readonly RgbColor[] = [
  { r: 58, g: 132, b: 198 },  // Cerulean blue
  { r: 46, g: 146, b: 176 },  // Prussian teal
  { r: 78, g: 112, b: 204 },  // Cobalt
];

const SERVER_SECRET_SWATCHES: readonly RgbColor[] = [
  { r: 196, g: 76, b: 68 },   // Vermilion red
  { r: 184, g: 72, b: 112 },  // Alizarin rose
  { r: 204, g: 92, b: 58 },   // Burnt sienna
];

const MALLORY_CLIENT_SWATCH: RgbColor = { r: 138, g: 64, b: 186 }; // Violet splice
const MALLORY_SERVER_SWATCH: RgbColor = { r: 46, g: 158, b: 108 }; // Acid malachite

function hashBigIntIndex(value: bigint, modulo: number): number {
  const folded = Number(((value % 997n) + 997n) % BigInt(modulo));
  return folded;
}

export function rgbToCss(color: RgbColor): string {
  return `rgb(${Math.round(color.r)}, ${Math.round(color.g)}, ${Math.round(color.b)})`;
}

/**
 * Commutative subtractive-like pigment blend across N equal-weight pigments:
 * uses geometric mean in linear-ish reflectance space so order never matters
 * and colors stay rich rather than turning flat grey.
 */
export function mixPigments(colors: readonly RgbColor[]): RgbColor {
  if (colors.length === 0) return { r: 180, g: 180, b: 180 };
  const invN = 1 / colors.length;
  let rProd = 1;
  let gProd = 1;
  let bProd = 1;

  for (const c of colors) {
    rProd *= Math.max(c.r / 255, 0.04);
    gProd *= Math.max(c.g / 255, 0.04);
    bProd *= Math.max(c.b / 255, 0.04);
  }

  return {
    r: Math.min(255, Math.round(Math.pow(rProd, invN) * 255)),
    g: Math.min(255, Math.round(Math.pow(gProd, invN) * 255)),
    b: Math.min(255, Math.round(Math.pow(bProd, invN) * 255)),
  };
}

export interface SessionPigments {
  readonly base: string;
  readonly clientSecret: string | null;
  readonly serverSecret: string | null;
  readonly clientPublic: string | null;
  readonly serverPublic: string | null;
  readonly malloryToClient: string | null;
  readonly malloryToServer: string | null;
  readonly clientShared: string | null;
  readonly serverShared: string | null;
}

export function computeSessionPigments(params: {
  readonly p: bigint;
  readonly g: bigint;
  readonly clientPrivate: bigint | null;
  readonly serverPrivate: bigint | null;
  readonly clientPublicSent: boolean;
  readonly serverPublicSent: boolean;
  readonly clientSharedReady: boolean;
  readonly serverSharedReady: boolean;
  readonly mitmActive: boolean;
}): SessionPigments {
  const baseColor = BASE_SWATCHES[hashBigIntIndex(params.p + params.g, BASE_SWATCHES.length)]!;
  const clientColor = params.clientPrivate
    ? CLIENT_SECRET_SWATCHES[hashBigIntIndex(params.clientPrivate, CLIENT_SECRET_SWATCHES.length)]!
    : null;
  const serverColor = params.serverPrivate
    ? SERVER_SECRET_SWATCHES[hashBigIntIndex(params.serverPrivate, SERVER_SECRET_SWATCHES.length)]!
    : null;

  const clientPublicColor =
    params.clientPublicSent && clientColor ? mixPigments([baseColor, clientColor]) : null;
  const serverPublicColor =
    params.serverPublicSent && serverColor ? mixPigments([baseColor, serverColor]) : null;

  const malloryToClientColor =
    params.mitmActive && params.serverPublicSent
      ? mixPigments([baseColor, MALLORY_CLIENT_SWATCH])
      : null;
  const malloryToServerColor =
    params.mitmActive && params.clientPublicSent
      ? mixPigments([baseColor, MALLORY_SERVER_SWATCH])
      : null;

  const clientSharedColor =
    params.clientSharedReady && clientColor
      ? params.mitmActive
        ? mixPigments([baseColor, clientColor, MALLORY_CLIENT_SWATCH])
        : serverColor
          ? mixPigments([baseColor, clientColor, serverColor])
          : null
      : null;

  const serverSharedColor =
    params.serverSharedReady && serverColor
      ? params.mitmActive
        ? mixPigments([baseColor, serverColor, MALLORY_SERVER_SWATCH])
        : clientColor
          ? mixPigments([baseColor, clientColor, serverColor])
          : null
      : null;

  return {
    base: rgbToCss(baseColor),
    clientSecret: clientColor ? rgbToCss(clientColor) : null,
    serverSecret: serverColor ? rgbToCss(serverColor) : null,
    clientPublic: clientPublicColor ? rgbToCss(clientPublicColor) : null,
    serverPublic: serverPublicColor ? rgbToCss(serverPublicColor) : null,
    malloryToClient: malloryToClientColor ? rgbToCss(malloryToClientColor) : null,
    malloryToServer: malloryToServerColor ? rgbToCss(malloryToServerColor) : null,
    clientShared: clientSharedColor ? rgbToCss(clientSharedColor) : null,
    serverShared: serverSharedColor ? rgbToCss(serverSharedColor) : null,
  };
}
