import type { DHGroup, PeerKeyValidation, TierId } from '../crypto/groups';
import {
  generatePrivateExponent,
  pickGroupForTier,
  validatePeerPublicKey,
} from '../crypto/groups';
import { formatBigIntCompact, modPow } from '../crypto/bigintMath';
import type {
  CipherMode,
  DerivedSessionMaterial,
  PartyId,
} from '../crypto/sessionCrypto';

export type HandshakePhase =
  | 'idle'
  | 'paramsAgreed'
  | 'privatesReady'
  | 'publicsExchanged'
  | 'sharedDerived';

export interface PartyState {
  readonly privateKey: bigint | null;
  readonly publicKey: bigint | null;
  readonly receivedPeerPublic: bigint | null;
  readonly peerValidation: PeerKeyValidation | null;
  readonly session: DerivedSessionMaterial | null;
}

export interface MalloryState {
  readonly active: boolean;
  readonly trapSmallSubgroup: boolean;
  readonly holdToTamper: boolean;
  readonly secretForClientLeg: bigint | null;
  readonly publicForClientLeg: bigint | null; // M_C sent to Client
  readonly secretForServerLeg: bigint | null;
  readonly publicForServerLeg: bigint | null; // M_S sent to Server
  readonly capturedClientPublic: bigint | null;
  readonly capturedServerPublic: bigint | null;
  readonly clientLegSession: DerivedSessionMaterial | null;
  readonly serverLegSession: DerivedSessionMaterial | null;
}

export type WireEventKind =
  | 'PARAMS'
  | 'CLIENT_PUB'
  | 'SERVER_PUB'
  | 'MALLORY_SPOOF'
  | 'SUBGROUP_REJECT'
  | 'MESSAGE'
  | 'SYSTEM';

export type WirePublicRole =
  | 'client-to-wire'
  | 'server-to-wire'
  | 'mallory-to-client'
  | 'mallory-to-server';

export interface WireLogEntry {
  readonly id: string;
  readonly epoch: number;
  readonly timeLabel: string;
  readonly kind: WireEventKind;
  readonly direction: 'broadcast' | 'c2s' | 's2c' | 'mitm' | 'system';
  readonly headline: string;
  readonly detail: string;
  readonly publicValue?: bigint;
  readonly wireRole?: WirePublicRole;
  readonly alert?: boolean;
}

export interface WireMessageFrame {
  readonly id: string;
  readonly epoch: number;
  readonly seq: number;
  readonly from: PartyId;
  readonly to: PartyId;
  readonly timeLabel: string;
  readonly cipher: CipherMode;
  readonly aes?: {
    readonly ivHex: string;
    readonly ciphertextHex: string;
    readonly tagHex: string;
    readonly aadText: string;
  };
  readonly caesar?: {
    readonly ciphertext: string;
    readonly shiftWasZero: boolean;
  };
  readonly malloryIntercept?: {
    readonly originalPlaintext: string;
    readonly forwardedPlaintext: string;
    readonly wasAltered: boolean;
    readonly senderLegPreview: string;
  };
}

export interface PendingMalloryFrame {
  readonly id: string;
  readonly epoch: number;
  readonly seq: number;
  readonly from: PartyId;
  readonly to: PartyId;
  readonly cipher: CipherMode;
  readonly interceptedPlaintext: string;
  readonly senderLegPreview: string;
}

export interface ActivePacketPulse {
  readonly id: number;
  readonly direction: 'broadcast' | 'c2s' | 's2c';
  readonly label: string;
  readonly swatchColor: string;
  readonly intercepted: boolean;
}

export interface SessionState {
  readonly epoch: number;
  readonly tier: TierId;
  readonly homage2019: boolean;
  readonly cipherMode: CipherMode;
  readonly group: DHGroup;
  readonly paramsAgreed: boolean;
  readonly client: PartyState;
  readonly server: PartyState;
  readonly mallory: MalloryState;
  readonly wireLog: readonly WireLogEntry[];
  readonly messages: readonly WireMessageFrame[];
  readonly pendingMalloryFrame: PendingMalloryFrame | null;
  readonly nextSeq: number;
  readonly sasVerifiedResult: 'idle' | 'matched' | 'mismatch';
}

function nowTimeLabel(): string {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

function makeEmptyParty(): PartyState {
  return {
    privateKey: null,
    publicKey: null,
    receivedPeerPublic: null,
    peerValidation: null,
    session: null,
  };
}

function makeEmptyMallory(
  active: boolean,
  trapSmallSubgroup = false,
  holdToTamper = false,
): MalloryState {
  return {
    active,
    trapSmallSubgroup,
    holdToTamper,
    secretForClientLeg: null,
    publicForClientLeg: null,
    secretForServerLeg: null,
    publicForServerLeg: null,
    capturedClientPublic: null,
    capturedServerPublic: null,
    clientLegSession: null,
    serverLegSession: null,
  };
}

let logCounter = 1;
function nextLogId(prefix: string): string {
  logCounter += 1;
  return `${prefix}-${logCounter}`;
}

export function createInitialSessionState(
  initialTier: Exclude<TierId, 'custom'> = 'toy',
  cipherMode: CipherMode = 'aes-gcm',
  homage2019 = false,
): SessionState {
  const group = pickGroupForTier(initialTier);
  return {
    epoch: 1,
    tier: initialTier,
    homage2019,
    cipherMode,
    group,
    paramsAgreed: false,
    client: makeEmptyParty(),
    server: makeEmptyParty(),
    mallory: makeEmptyMallory(false),
    wireLog: [],
    messages: [],
    pendingMalloryFrame: null,
    nextSeq: 1,
    sasVerifiedResult: 'idle',
  };
}

/**
 * Pure single-source-of-truth handshake phase derived strictly from state values.
 */
export function deriveHandshakePhase(state: SessionState): HandshakePhase {
  if (!state.paramsAgreed) return 'idle';
  if (state.client.privateKey === null || state.server.privateKey === null) {
    return 'paramsAgreed';
  }
  const clientPeerOk =
    state.client.receivedPeerPublic !== null &&
    state.client.peerValidation?.valid === true;
  const serverPeerOk =
    state.server.receivedPeerPublic !== null &&
    state.server.peerValidation?.valid === true;

  if (!clientPeerOk || !serverPeerOk) {
    return 'privatesReady';
  }
  if (state.client.session === null || state.server.session === null) {
    return 'publicsExchanged';
  }
  return 'sharedDerived';
}

export interface ActionAvailability {
  readonly phase: HandshakePhase;
  readonly canAgreeParams: boolean;
  readonly canClientGeneratePrivate: boolean;
  readonly canServerGeneratePrivate: boolean;
  readonly canClientSendPublic: boolean;
  readonly canServerSendPublic: boolean;
  readonly canClientDeriveShared: boolean;
  readonly canServerDeriveShared: boolean;
  readonly canVerifySas: boolean;
  readonly canSendMessages: boolean;
}

export function deriveAvailability(state: SessionState): ActionAvailability {
  const phase = deriveHandshakePhase(state);
  const clientPeerValid =
    state.client.receivedPeerPublic !== null &&
    state.client.peerValidation?.valid === true;
  const serverPeerValid =
    state.server.receivedPeerPublic !== null &&
    state.server.peerValidation?.valid === true;

  const mallorySessionsReady =
    !state.mallory.active ||
    (state.mallory.clientLegSession !== null &&
      state.mallory.serverLegSession !== null);

  return {
    phase,
    canAgreeParams: !state.paramsAgreed,
    canClientGeneratePrivate: state.paramsAgreed,
    canServerGeneratePrivate: state.paramsAgreed,
    canClientSendPublic:
      state.paramsAgreed &&
      state.client.privateKey !== null &&
      state.client.publicKey === null,
    canServerSendPublic:
      state.paramsAgreed &&
      state.server.privateKey !== null &&
      state.server.publicKey === null,
    canClientDeriveShared:
      state.client.privateKey !== null &&
      clientPeerValid &&
      state.client.session === null,
    canServerDeriveShared:
      state.server.privateKey !== null &&
      serverPeerValid &&
      state.server.session === null,
    canVerifySas:
      state.client.session !== null && state.server.session !== null,
    canSendMessages:
      phase === 'sharedDerived' &&
      mallorySessionsReady &&
      state.pendingMalloryFrame === null,
  };
}

export type SessionAction =
  | { type: 'AGREE_PARAMS' }
  | { type: 'CYCLE_GROUP_IN_TIER' }
  | { type: 'SET_TIER'; tier: Exclude<TierId, 'custom'> }
  | { type: 'ACTIVATE_2019_MODE' }
  | { type: 'APPLY_CUSTOM_GROUP'; group: DHGroup }
  | { type: 'SET_CIPHER_MODE'; mode: CipherMode }
  | { type: 'GENERATE_PRIVATE'; party: PartyId }
  | { type: 'SEND_PUBLIC'; party: PartyId }
  | {
      type: 'SET_DERIVED_SESSION';
      epoch: number;
      party: PartyId;
      session: DerivedSessionMaterial;
    }
  | {
      type: 'SET_MALLORY_SESSIONS';
      epoch: number;
      clientLegSession: DerivedSessionMaterial | null;
      serverLegSession: DerivedSessionMaterial | null;
    }
  | { type: 'TOGGLE_MALLORY'; active: boolean }
  | { type: 'SET_MALLORY_TRAP'; enabled: boolean }
  | { type: 'SET_MALLORY_HOLD'; enabled: boolean }
  | { type: 'QUEUE_MALLORY_FRAME'; epoch: number; pending: PendingMalloryFrame }
  | { type: 'DELIVER_MESSAGE_FRAME'; epoch: number; frame: WireMessageFrame }
  | { type: 'VERIFY_SAS_OOB' }
  | { type: 'RESET_SESSION' };

function invalidateHandshake(
  state: SessionState,
  overrides: Partial<SessionState>,
  systemHeadline: string,
  systemDetail: string,
): SessionState {
  const nextEpoch = state.epoch + 1;
  const keepParamsAgreed = overrides.paramsAgreed ?? state.paramsAgreed;
  const nextMalloryActive = overrides.mallory?.active ?? state.mallory.active;
  const nextMalloryTrap =
    overrides.mallory?.trapSmallSubgroup ?? state.mallory.trapSmallSubgroup;
  const nextMalloryHold =
    overrides.mallory?.holdToTamper ?? state.mallory.holdToTamper;

  const entry: WireLogEntry = {
    id: nextLogId('sys'),
    epoch: nextEpoch,
    timeLabel: nowTimeLabel(),
    kind: 'SYSTEM',
    direction: 'system',
    headline: systemHeadline,
    detail: systemDetail,
  };

  return {
    ...state,
    ...overrides,
    epoch: nextEpoch,
    paramsAgreed: keepParamsAgreed,
    client: makeEmptyParty(),
    server: makeEmptyParty(),
    mallory: makeEmptyMallory(nextMalloryActive, nextMalloryTrap, nextMalloryHold),
    wireLog: [entry],
    messages: [],
    pendingMalloryFrame: null,
    nextSeq: 1,
    sasVerifiedResult: 'idle',
  };
}

export function sessionReducer(
  state: SessionState,
  action: SessionAction,
): SessionState {
  switch (action.type) {
    case 'AGREE_PARAMS': {
      if (state.paramsAgreed) return state;
      const orderNote = state.group.q
        ? `q = ${formatBigIntCompact(state.group.q, 20, 6)} (order-q subgroup)`
        : 'prime field (non-safe prime)';
      const entry: WireLogEntry = {
        id: nextLogId('params'),
        epoch: state.epoch,
        timeLabel: nowTimeLabel(),
        kind: 'PARAMS',
        direction: 'broadcast',
        headline: `Public parameters agreed (${state.group.label})`,
        detail: `p = ${formatBigIntCompact(state.group.p, 20, 6)}, g = ${state.group.g.toString(10)}, ${orderNote}`,
      };
      return {
        ...state,
        paramsAgreed: true,
        wireLog: [...state.wireLog, entry],
      };
    }

    case 'SET_TIER': {
      const nextGroup = pickGroupForTier(action.tier, state.group.p);
      return invalidateHandshake(
        state,
        {
          tier: action.tier,
          homage2019: false,
          group: nextGroup,
          paramsAgreed: false,
        },
        `Switched security tier to ${nextGroup.label}`,
        `Session reset (epoch #${state.epoch + 1}). Agree public parameters (p, g) to begin.`,
      );
    }

    case 'CYCLE_GROUP_IN_TIER': {
      if (state.tier === 'custom' || state.tier === 'group14') return state;
      const nextGroup = pickGroupForTier(state.tier, state.group.p);
      return invalidateHandshake(
        state,
        {
          group: nextGroup,
          paramsAgreed: false,
        },
        `Loaded fresh ${nextGroup.label} safe prime`,
        `New prime p = ${nextGroup.p.toString(10)}, g = ${nextGroup.g.toString(10)}.`,
      );
    }

    case 'ACTIVATE_2019_MODE': {
      const nextGroup = pickGroupForTier('toy', state.group.p);
      return invalidateHandshake(
        state,
        {
          tier: 'toy',
          homage2019: true,
          cipherMode: 'caesar',
          group: nextGroup,
          paramsAgreed: false,
        },
        '2019 Homage Mode armed (1000–2000 prime + Caesar cipher)',
        'Original project scale restored. Watch Eve crack both the discrete log and Caesar shift live.',
      );
    }

    case 'APPLY_CUSTOM_GROUP': {
      return invalidateHandshake(
        state,
        {
          tier: 'custom',
          homage2019: false,
          group: action.group,
          paramsAgreed: false,
        },
        `Loaded custom parameters (${action.group.bitLength}-bit)`,
        `p = ${formatBigIntCompact(action.group.p, 20, 6)}, g = ${action.group.g.toString(10)}.`,
      );
    }

    case 'SET_CIPHER_MODE': {
      if (state.cipherMode === action.mode) return state;
      const entry: WireLogEntry = {
        id: nextLogId('cipher'),
        epoch: state.epoch,
        timeLabel: nowTimeLabel(),
        kind: 'SYSTEM',
        direction: 'system',
        headline:
          action.mode === 'aes-gcm'
            ? 'Cipher switched to HKDF + AES-256-GCM'
            : 'Cipher switched to Caesar Shift (Homage)',
        detail:
          action.mode === 'aes-gcm'
            ? 'New frames use direction-separated 256-bit AES-GCM with 128-bit auth tags.'
            : 'New frames shift ASCII letters by s mod 26 (no integrity tag; all 26 shifts brute-forceable).',
      };
      return {
        ...state,
        cipherMode: action.mode,
        homage2019: action.mode === 'caesar' && state.tier === 'toy' ? state.homage2019 : false,
        wireLog: [...state.wireLog, entry],
      };
    }

    case 'GENERATE_PRIVATE': {
      if (!state.paramsAgreed) return state;
      const nextPrivate = generatePrivateExponent(state.group);
      const target = action.party === 'client' ? state.client : state.server;
      const other = action.party === 'client' ? state.server : state.client;

      // If publics or sessions already existed, regenerating a private key
      // increments epoch and clears all downstream handshake artifacts & messages.
      const hadDownstream =
        target.publicKey !== null ||
        other.publicKey !== null ||
        state.messages.length > 0;

      if (hadDownstream) {
        const nextEpoch = state.epoch + 1;
        const freshClient: PartyState =
          action.party === 'client'
            ? { ...makeEmptyParty(), privateKey: nextPrivate }
            : { ...makeEmptyParty(), privateKey: state.client.privateKey };
        const freshServer: PartyState =
          action.party === 'server'
            ? { ...makeEmptyParty(), privateKey: nextPrivate }
            : { ...makeEmptyParty(), privateKey: state.server.privateKey };

        const paramsEntry: WireLogEntry = {
          id: nextLogId('params'),
          epoch: nextEpoch,
          timeLabel: nowTimeLabel(),
          kind: 'PARAMS',
          direction: 'broadcast',
          headline: `Public parameters retained (${state.group.label})`,
          detail: `p = ${formatBigIntCompact(state.group.p, 20, 6)}, g = ${state.group.g.toString(10)}`,
        };
        const sysEntry: WireLogEntry = {
          id: nextLogId('reroll'),
          epoch: nextEpoch,
          timeLabel: nowTimeLabel(),
          kind: 'SYSTEM',
          direction: 'system',
          headline: `${action.party === 'client' ? 'Client' : 'Server'} rotated private secret`,
          detail: `Epoch #${nextEpoch}: prior public keys, shared secret, and messages invalidated.`,
        };

        return {
          ...state,
          epoch: nextEpoch,
          client: freshClient,
          server: freshServer,
          mallory: makeEmptyMallory(
            state.mallory.active,
            state.mallory.trapSmallSubgroup,
            state.mallory.holdToTamper,
          ),
          wireLog: [paramsEntry, sysEntry],
          messages: [],
          pendingMalloryFrame: null,
          nextSeq: 1,
          sasVerifiedResult: 'idle',
        };
      }

      if (action.party === 'client') {
        return {
          ...state,
          client: { ...state.client, privateKey: nextPrivate },
        };
      }
      return {
        ...state,
        server: { ...state.server, privateKey: nextPrivate },
      };
    }

    case 'SEND_PUBLIC': {
      if (!state.paramsAgreed) return state;
      const sender = action.party === 'client' ? state.client : state.server;
      if (sender.privateKey === null || sender.publicKey !== null) {
        return state;
      }

      const ownPublic = modPow(state.group.g, sender.privateKey, state.group.p);
      const newLogs: WireLogEntry[] = [];

      if (action.party === 'client') {
        newLogs.push({
          id: nextLogId('cpub'),
          epoch: state.epoch,
          timeLabel: nowTimeLabel(),
          kind: 'CLIENT_PUB',
          direction: 'c2s',
          headline: 'Client transmitted public key A = g^a mod p',
          detail: `A = ${formatBigIntCompact(ownPublic, 24, 8)}`,
          publicValue: ownPublic,
          wireRole: 'client-to-wire',
        });

        let deliveredToServer = ownPublic;
        let nextMallory = state.mallory;

        if (state.mallory.active) {
          if (state.mallory.trapSmallSubgroup) {
            deliveredToServer = state.group.p - 1n;
            nextMallory = {
              ...state.mallory,
              capturedClientPublic: ownPublic,
              publicForServerLeg: deliveredToServer,
            };
            newLogs.push({
              id: nextLogId('mitm-trap'),
              epoch: state.epoch,
              timeLabel: nowTimeLabel(),
              kind: 'MALLORY_SPOOF',
              direction: 'mitm',
              headline: 'Mallory injected small-subgroup trap Y = p − 1 → Server',
              detail: `Intercepted A; substituted order-2 element Y = ${formatBigIntCompact(deliveredToServer, 24, 8)}.`,
              publicValue: deliveredToServer,
              wireRole: 'mallory-to-server',
              alert: true,
            });
          } else {
            const mS = generatePrivateExponent(state.group);
            const pubMS = modPow(state.group.g, mS, state.group.p);
            deliveredToServer = pubMS;
            nextMallory = {
              ...state.mallory,
              capturedClientPublic: ownPublic,
              secretForServerLeg: mS,
              publicForServerLeg: pubMS,
            };
            newLogs.push({
              id: nextLogId('mitm-s'),
              epoch: state.epoch,
              timeLabel: nowTimeLabel(),
              kind: 'MALLORY_SPOOF',
              direction: 'mitm',
              headline: 'Mallory intercepted A and forged M_S → Server',
              detail: `Held real A; forwarded M_S = ${formatBigIntCompact(pubMS, 24, 8)} using Mallory secret m_S.`,
              publicValue: pubMS,
              wireRole: 'mallory-to-server',
              alert: true,
            });
          }
        }

        const validation = validatePeerPublicKey(deliveredToServer, state.group);
        if (!validation.valid) {
          newLogs.push({
            id: nextLogId('rej-s'),
            epoch: state.epoch,
            timeLabel: nowTimeLabel(),
            kind: 'SUBGROUP_REJECT',
            direction: 'system',
            headline: 'Server REJECTED peer public key!',
            detail: validation.reason,
            alert: true,
          });
        }

        return {
          ...state,
          client: { ...state.client, publicKey: ownPublic },
          server: {
            ...state.server,
            receivedPeerPublic: deliveredToServer,
            peerValidation: validation,
          },
          mallory: nextMallory,
          wireLog: [...state.wireLog, ...newLogs],
        };
      } else {
        newLogs.push({
          id: nextLogId('spub'),
          epoch: state.epoch,
          timeLabel: nowTimeLabel(),
          kind: 'SERVER_PUB',
          direction: 's2c',
          headline: 'Server transmitted public key B = g^b mod p',
          detail: `B = ${formatBigIntCompact(ownPublic, 24, 8)}`,
          publicValue: ownPublic,
          wireRole: 'server-to-wire',
        });

        let deliveredToClient = ownPublic;
        let nextMallory = state.mallory;

        if (state.mallory.active) {
          if (state.mallory.trapSmallSubgroup) {
            deliveredToClient = state.group.p - 1n;
            nextMallory = {
              ...state.mallory,
              capturedServerPublic: ownPublic,
              publicForClientLeg: deliveredToClient,
            };
            newLogs.push({
              id: nextLogId('mitm-trap-c'),
              epoch: state.epoch,
              timeLabel: nowTimeLabel(),
              kind: 'MALLORY_SPOOF',
              direction: 'mitm',
              headline: 'Mallory injected small-subgroup trap Y = p − 1 → Client',
              detail: `Intercepted B; substituted order-2 element Y = ${formatBigIntCompact(deliveredToClient, 24, 8)}.`,
              publicValue: deliveredToClient,
              wireRole: 'mallory-to-client',
              alert: true,
            });
          } else {
            const mC = generatePrivateExponent(state.group);
            const pubMC = modPow(state.group.g, mC, state.group.p);
            deliveredToClient = pubMC;
            nextMallory = {
              ...state.mallory,
              capturedServerPublic: ownPublic,
              secretForClientLeg: mC,
              publicForClientLeg: pubMC,
            };
            newLogs.push({
              id: nextLogId('mitm-c'),
              epoch: state.epoch,
              timeLabel: nowTimeLabel(),
              kind: 'MALLORY_SPOOF',
              direction: 'mitm',
              headline: 'Mallory intercepted B and forged M_C → Client',
              detail: `Held real B; forwarded M_C = ${formatBigIntCompact(pubMC, 24, 8)} using Mallory secret m_C.`,
              publicValue: pubMC,
              wireRole: 'mallory-to-client',
              alert: true,
            });
          }
        }

        const validation = validatePeerPublicKey(deliveredToClient, state.group);
        if (!validation.valid) {
          newLogs.push({
            id: nextLogId('rej-c'),
            epoch: state.epoch,
            timeLabel: nowTimeLabel(),
            kind: 'SUBGROUP_REJECT',
            direction: 'system',
            headline: 'Client REJECTED peer public key!',
            detail: validation.reason,
            alert: true,
          });
        }

        return {
          ...state,
          server: { ...state.server, publicKey: ownPublic },
          client: {
            ...state.client,
            receivedPeerPublic: deliveredToClient,
            peerValidation: validation,
          },
          mallory: nextMallory,
          wireLog: [...state.wireLog, ...newLogs],
        };
      }
    }

    case 'SET_DERIVED_SESSION': {
      if (action.epoch !== state.epoch) return state;
      if (action.party === 'client') {
        return {
          ...state,
          client: { ...state.client, session: action.session },
          sasVerifiedResult: 'idle',
        };
      }
      return {
        ...state,
        server: { ...state.server, session: action.session },
        sasVerifiedResult: 'idle',
      };
    }

    case 'SET_MALLORY_SESSIONS': {
      if (action.epoch !== state.epoch || !state.mallory.active) return state;
      return {
        ...state,
        mallory: {
          ...state.mallory,
          clientLegSession: action.clientLegSession ?? state.mallory.clientLegSession,
          serverLegSession: action.serverLegSession ?? state.mallory.serverLegSession,
        },
      };
    }

    case 'TOGGLE_MALLORY': {
      if (state.mallory.active === action.active) return state;
      const nextEpoch = state.epoch + 1;
      const baseLogs: WireLogEntry[] = [];
      if (state.paramsAgreed) {
        baseLogs.push({
          id: nextLogId('params'),
          epoch: nextEpoch,
          timeLabel: nowTimeLabel(),
          kind: 'PARAMS',
          direction: 'broadcast',
          headline: `Public parameters active (${state.group.label})`,
          detail: `p = ${formatBigIntCompact(state.group.p, 20, 6)}, g = ${state.group.g.toString(10)}`,
        });
      }
      baseLogs.push({
        id: nextLogId('splice'),
        epoch: nextEpoch,
        timeLabel: nowTimeLabel(),
        kind: 'SYSTEM',
        direction: action.active ? 'mitm' : 'system',
        headline: action.active
          ? 'Channel re-patched — Mallory MitM splice engaged'
          : 'Channel restored — Mallory removed from wire',
        detail:
          'Active handshake invalidated (Mallory cannot retroactively split an old key). Re-run key exchange.',
        alert: action.active,
      });

      return {
        ...state,
        epoch: nextEpoch,
        client: makeEmptyParty(),
        server: makeEmptyParty(),
        mallory: makeEmptyMallory(action.active, false, false),
        wireLog: baseLogs,
        messages: [],
        pendingMalloryFrame: null,
        nextSeq: 1,
        sasVerifiedResult: 'idle',
      };
    }

    case 'SET_MALLORY_TRAP': {
      if (!state.mallory.active || state.mallory.trapSmallSubgroup === action.enabled) {
        return state;
      }
      const nextEpoch = state.epoch + 1;
      const baseLogs: WireLogEntry[] = [];
      if (state.paramsAgreed) {
        baseLogs.push({
          id: nextLogId('params'),
          epoch: nextEpoch,
          timeLabel: nowTimeLabel(),
          kind: 'PARAMS',
          direction: 'broadcast',
          headline: `Public parameters active (${state.group.label})`,
          detail: `p = ${formatBigIntCompact(state.group.p, 20, 6)}, g = ${state.group.g.toString(10)}`,
        });
      }
      baseLogs.push({
        id: nextLogId('trapmode'),
        epoch: nextEpoch,
        timeLabel: nowTimeLabel(),
        kind: 'SYSTEM',
        direction: 'mitm',
        headline: action.enabled
          ? 'Mallory armed Small-Subgroup Trap (Y = p − 1)'
          : 'Mallory switched to Valid Key Spoof (M = g^m mod p)',
        detail: 'Handshake reset to test the selected active attack vector.',
        alert: true,
      });

      return {
        ...state,
        epoch: nextEpoch,
        client: makeEmptyParty(),
        server: makeEmptyParty(),
        mallory: makeEmptyMallory(true, action.enabled, state.mallory.holdToTamper),
        wireLog: baseLogs,
        messages: [],
        pendingMalloryFrame: null,
        nextSeq: 1,
        sasVerifiedResult: 'idle',
      };
    }

    case 'SET_MALLORY_HOLD': {
      if (!state.mallory.active) return state;
      return {
        ...state,
        mallory: {
          ...state.mallory,
          holdToTamper: action.enabled,
        },
      };
    }

    case 'QUEUE_MALLORY_FRAME': {
      if (
        action.epoch !== state.epoch ||
        !state.mallory.active ||
        state.pendingMalloryFrame !== null ||
        action.pending.seq !== state.nextSeq
      ) {
        return state;
      }
      return {
        ...state,
        pendingMalloryFrame: action.pending,
      };
    }

    case 'DELIVER_MESSAGE_FRAME': {
      if (
        action.epoch !== state.epoch ||
        action.frame.seq !== state.nextSeq ||
        state.messages.some((m) => m.id === action.frame.id)
      ) {
        return state;
      }
      const f = action.frame;
      const summary =
        f.cipher === 'aes-gcm' && f.aes
          ? `seq=#${f.seq} IV=${f.aes.ivHex.slice(0, 8)}… CT=${f.aes.ciphertextHex.slice(0, 16)}… TAG=${f.aes.tagHex.slice(0, 8)}…`
          : `seq=#${f.seq} CAESAR="${f.caesar?.ciphertext ?? ''}"`;

      const entry: WireLogEntry = {
        id: nextLogId('msg'),
        epoch: state.epoch,
        timeLabel: f.timeLabel,
        kind: 'MESSAGE',
        direction: f.from === 'client' ? 'c2s' : 's2c',
        headline: `${f.from === 'client' ? 'Client → Server' : 'Server → Client'} encrypted frame #${f.seq}${f.malloryIntercept?.wasAltered ? ' [REWRITTEN BY MALLORY]' : ''}`,
        detail: summary,
        alert: f.malloryIntercept?.wasAltered ?? false,
      };

      return {
        ...state,
        messages: [...state.messages, f],
        pendingMalloryFrame: null,
        nextSeq: state.nextSeq + 1,
        wireLog: [...state.wireLog, entry],
      };
    }

    case 'VERIFY_SAS_OOB': {
      if (!state.client.session || !state.server.session) return state;
      const matched =
        state.client.session.sasHex === state.server.session.sasHex &&
        state.client.session.sasWords.join(' ') ===
          state.server.session.sasWords.join(' ');
      return {
        ...state,
        sasVerifiedResult: matched ? 'matched' : 'mismatch',
      };
    }

    case 'RESET_SESSION': {
      return invalidateHandshake(
        state,
        { paramsAgreed: false },
        'Session cleared',
        `Workbench reset to ${state.group.label} (epoch #${state.epoch + 1}).`,
      );
    }

    default:
      return state;
  }
}
