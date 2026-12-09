import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useReducer,
  useRef,
  useState,
} from 'react';
import { History, Play, RotateCcw, Square } from 'lucide-react';
import { modPow } from './crypto/bigintMath';
import { playKeyClunk, playPacketBlip } from './crypto/audio';
import type {
  BsgsWorkerRequest,
  BsgsWorkerResponse,
} from './crypto/bsgs.worker';
import type { BsgsResult } from './crypto/bsgs';
import type { DHGroup } from './crypto/groups';
import { computeSessionPigments } from './crypto/pigment';
import {
  buildFrameAad,
  caesarShift,
  decryptAesGcm,
  deriveSessionMaterial,
  encryptAesGcm,
  type CipherMode,
  type PartyId,
} from './crypto/sessionCrypto';
import {
  createInitialSessionState,
  deriveAvailability,
  sessionReducer,
  type ActivePacketPulse,
  type PendingMalloryFrame,
  type SessionAction,
  type WireMessageFrame,
} from './state/sessionMachine';
import { ClientMachine } from './components/ClientMachine';
import { ChannelColumn, type EveWiretapState } from './components/ChannelColumn';
import { ServerMachine } from './components/ServerMachine';
import { MessengerStrip } from './components/MessengerStrip';
import { DeepDiveDrawer } from './components/DeepDiveDrawer';

const INITIAL_EVE: EveWiretapState = {
  status: 'idle',
  progress: null,
  result: null,
  errorMessage: null,
  crackedA: null,
  crackedB: null,
  sessions: { clean: null, clientLeg: null, serverLeg: null },
  suppressedDueToReject: false,
  decryptedFrameCount: 0,
};

interface PendingConfirmAction {
  readonly label: string;
  readonly onConfirm: () => void;
}

function nowTimeLabel(): string {
  return new Date().toTimeString().slice(0, 8);
}

export function App() {
  const [state, dispatch] = useReducer(
    sessionReducer,
    undefined,
    () => createInitialSessionState('toy', 'aes-gcm', false),
  );
  const [audioEnabled, setAudioEnabled] = useState(false);
  const [pulse, setPulse] = useState<ActivePacketPulse | null>(null);
  const [serverBusyPulse, setServerBusyPulse] = useState(false);
  const [eve, setEve] = useState<EveWiretapState>(INITIAL_EVE);
  const [autoRunning, setAutoRunning] = useState(false);
  const [sending, setSending] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState<PendingConfirmAction | null>(null);

  const stateRef = useRef(state);
  useLayoutEffect(() => {
    stateRef.current = state;
  }, [state]);

  const sendInFlightRef = useRef(false);
  const pulseIdRef = useRef(0);
  const pulseTimerRef = useRef<number | null>(null);
  const busyTimerRef = useRef<number | null>(null);
  const bsgsWorkerRef = useRef<Worker | null>(null);
  const autoAbortRef = useRef<AbortController | null>(null);

  const availability = useMemo(() => deriveAvailability(state), [state]);

  const pigments = useMemo(
    () =>
      computeSessionPigments({
        p: state.group.p,
        g: state.group.g,
        clientPrivate: state.client.privateKey,
        serverPrivate: state.server.privateKey,
        clientPublicSent: state.client.publicKey !== null,
        serverPublicSent: state.server.publicKey !== null,
        clientSharedReady: state.client.session !== null,
        serverSharedReady: state.server.session !== null,
        mitmActive: state.mallory.active,
      }),
    [state],
  );

  // Extract Eve's strictly public observations 100% from the wire transcript.
  const eveWireView = useMemo(() => {
    let seenA: bigint | null = null;
    let seenB: bigint | null = null;
    let seenMC: bigint | null = null;
    let seenMS: bigint | null = null;
    let anyRejected = false;

    for (const entry of state.wireLog) {
      if (entry.wireRole === 'client-to-wire' && entry.publicValue !== undefined) {
        seenA = entry.publicValue;
      } else if (entry.wireRole === 'server-to-wire' && entry.publicValue !== undefined) {
        seenB = entry.publicValue;
      } else if (entry.wireRole === 'mallory-to-client' && entry.publicValue !== undefined) {
        seenMC = entry.publicValue;
      } else if (entry.wireRole === 'mallory-to-server' && entry.publicValue !== undefined) {
        seenMS = entry.publicValue;
      }
      if (entry.kind === 'SUBGROUP_REJECT') {
        anyRejected = true;
      }
    }

    const mitmSpoofSeen = seenMC !== null || seenMS !== null;
    return { seenA, seenB, seenMC, seenMS, anyRejected, mitmSpoofSeen };
  }, [state.wireLog]);

  const stopBsgsWorker = useCallback(() => {
    if (bsgsWorkerRef.current) {
      bsgsWorkerRef.current.terminate();
      bsgsWorkerRef.current = null;
    }
  }, []);

  const cancelAutoRun = useCallback(() => {
    if (autoAbortRef.current) {
      autoAbortRef.current.abort();
      autoAbortRef.current = null;
    }
    setAutoRunning(false);
  }, []);

  // Epoch boundary cleanup: kills stale BSGS workers, clears in-flight send lock, resets Eve.
  useEffect(() => {
    stopBsgsWorker();
    sendInFlightRef.current = false;
    setSending(false);
    setEve(INITIAL_EVE);
  }, [state.epoch, stopBsgsWorker]);

  // Cleanup all timers/workers on unmount.
  useEffect(() => {
    return () => {
      stopBsgsWorker();
      cancelAutoRun();
      if (pulseTimerRef.current !== null) window.clearTimeout(pulseTimerRef.current);
      if (busyTimerRef.current !== null) window.clearTimeout(busyTimerRef.current);
    };
  }, [stopBsgsWorker, cancelAutoRun]);

  // Reactively derive Eve's session key(s) strictly from public wire transcript + cracked exponent(s).
  // Handles both clean channels (even when Eve cracked A before B arrived) and Mallory's two legs,
  // and suppresses derivation whenever a peer rejected a trap key.
  useEffect(() => {
    if (eve.crackedA === null && eve.crackedB === null) return;
    const capturedEpoch = state.epoch;
    const group = state.group;

    if (eveWireView.anyRejected) {
      setEve((prev) =>
        prev.suppressedDueToReject &&
        prev.sessions.clean === null &&
        prev.sessions.clientLeg === null &&
        prev.sessions.serverLeg === null
          ? prev
          : {
              ...prev,
              suppressedDueToReject: true,
              sessions: { clean: null, clientLeg: null, serverLeg: null },
              decryptedFrameCount: 0,
            },
      );
      return;
    }

    let cancelled = false;
    void (async () => {
      let clean: EveWiretapState['sessions']['clean'] = null;
      let clientLeg: EveWiretapState['sessions']['clientLeg'] = null;
      let serverLeg: EveWiretapState['sessions']['serverLeg'] = null;

      if (!eveWireView.mitmSpoofSeen) {
        if (
          eve.crackedA !== null &&
          eveWireView.seenA !== null &&
          eveWireView.seenB !== null
        ) {
          const s = modPow(eveWireView.seenB, eve.crackedA, group.p);
          clean = await deriveSessionMaterial(
            s,
            group,
            eveWireView.seenA,
            eveWireView.seenB,
          );
        }
      } else {
        // Spliced wire: Client<->Mallory leg uses (A, M_C) and Mallory<->Server leg uses (M_S, B)
        const cPromise =
          eve.crackedA !== null &&
          eveWireView.seenA !== null &&
          eveWireView.seenMC !== null
            ? deriveSessionMaterial(
                modPow(eveWireView.seenMC, eve.crackedA, group.p),
                group,
                eveWireView.seenA,
                eveWireView.seenMC,
              )
            : Promise.resolve(null);

        const sPromise =
          eve.crackedB !== null &&
          eveWireView.seenB !== null &&
          eveWireView.seenMS !== null
            ? deriveSessionMaterial(
                modPow(eveWireView.seenMS, eve.crackedB, group.p),
                group,
                eveWireView.seenMS,
                eveWireView.seenB,
              )
            : Promise.resolve(null);

        [clientLeg, serverLeg] = await Promise.all([cPromise, sPromise]);
      }

      if (cancelled || stateRef.current.epoch !== capturedEpoch) return;

      // Count only frames for which Eve genuinely holds the matching leg key.
      const count = stateRef.current.messages.reduce((acc, frame) => {
        if (frame.malloryIntercept !== undefined) {
          const leg = frame.to === 'server' ? serverLeg : clientLeg;
          return acc + (leg ? 1 : 0);
        }
        return acc + (clean ? 1 : 0);
      }, 0);

      setEve((prev) => ({
        ...prev,
        suppressedDueToReject: false,
        sessions: { clean, clientLeg, serverLeg },
        decryptedFrameCount: count,
      }));
    })();

    return () => {
      cancelled = true;
    };
  }, [
    eve.crackedA,
    eve.crackedB,
    eveWireView.seenA,
    eveWireView.seenB,
    eveWireView.seenMC,
    eveWireView.seenMS,
    eveWireView.anyRejected,
    eveWireView.mitmSpoofSeen,
    state.epoch,
    state.group,
    state.messages.length,
  ]);

  // Auto-derive Mallory's two split sessions with narrow dependency tracking.
  const {
    active: malloryActive,
    trapSmallSubgroup: malloryTrap,
    clientLegSession: malloryClientLeg,
    serverLegSession: malloryServerLeg,
    capturedClientPublic: malloryCapClient,
    secretForClientLeg: mallorySecClient,
    publicForClientLeg: malloryPubClient,
    capturedServerPublic: malloryCapServer,
    secretForServerLeg: mallorySecServer,
    publicForServerLeg: malloryPubServer,
  } = state.mallory;

  useEffect(() => {
    if (!malloryActive || malloryTrap) return;

    const needClientLeg =
      malloryClientLeg === null &&
      malloryCapClient !== null &&
      mallorySecClient !== null &&
      malloryPubClient !== null;

    const needServerLeg =
      malloryServerLeg === null &&
      malloryCapServer !== null &&
      mallorySecServer !== null &&
      malloryPubServer !== null;

    if (!needClientLeg && !needServerLeg) return;

    const capturedEpoch = state.epoch;
    const group = state.group;
    let cancelled = false;

    void (async () => {
      const clientLegPromise = needClientLeg
        ? deriveSessionMaterial(
            modPow(malloryCapClient, mallorySecClient, group.p),
            group,
            malloryCapClient,
            malloryPubClient,
          )
        : Promise.resolve(null);

      const serverLegPromise = needServerLeg
        ? deriveSessionMaterial(
            modPow(malloryCapServer, mallorySecServer, group.p),
            group,
            malloryPubServer,
            malloryCapServer,
          )
        : Promise.resolve(null);

      const [cLeg, sLeg] = await Promise.all([clientLegPromise, serverLegPromise]);
      if (cancelled || stateRef.current.epoch !== capturedEpoch) return;

      dispatch({
        type: 'SET_MALLORY_SESSIONS',
        epoch: capturedEpoch,
        clientLegSession: cLeg,
        serverLegSession: sLeg,
      });
    })();

    return () => {
      cancelled = true;
    };
  }, [
    state.epoch,
    state.group,
    malloryActive,
    malloryTrap,
    malloryClientLeg,
    malloryServerLeg,
    malloryCapClient,
    mallorySecClient,
    malloryPubClient,
    malloryCapServer,
    mallorySecServer,
    malloryPubServer,
  ]);

  const triggerPulse = useCallback(
    (
      direction: ActivePacketPulse['direction'],
      label: string,
      swatchColor: string,
      intercepted = false,
    ) => {
      pulseIdRef.current += 1;
      setPulse({
        id: pulseIdRef.current,
        direction,
        label,
        swatchColor,
        intercepted,
      });
      if (pulseTimerRef.current !== null) window.clearTimeout(pulseTimerRef.current);
      pulseTimerRef.current = window.setTimeout(() => setPulse(null), 950);

      if (direction === 's2c' || direction === 'c2s') {
        setServerBusyPulse(true);
        if (busyTimerRef.current !== null) window.clearTimeout(busyTimerRef.current);
        busyTimerRef.current = window.setTimeout(() => setServerBusyPulse(false), 600);
      }
    },
    [],
  );

  const guardDestructive = useCallback(
    (label: string, run: () => void) => {
      cancelAutoRun();
      playKeyClunk(audioEnabled);
      if (stateRef.current.messages.length > 0) {
        setConfirmDiscard({ label, onConfirm: run });
        return;
      }
      run();
    },
    [audioEnabled, cancelAutoRun],
  );

  const requestGuardedAction = useCallback(
    (label: string, action: SessionAction) => {
      guardDestructive(label, () => dispatch(action));
    },
    [guardDestructive],
  );

  const handleAgreeParams = useCallback(() => {
    playKeyClunk(audioEnabled);
    playPacketBlip(audioEnabled, 'client');
    dispatch({ type: 'AGREE_PARAMS' });
    triggerPulse('broadcast', 'PARAMS (p, g)', pigments.base, false);
  }, [audioEnabled, pigments.base, triggerPulse]);

  const handleGeneratePrivate = useCallback(
    (party: PartyId) => {
      playKeyClunk(audioEnabled);
      dispatch({ type: 'GENERATE_PRIVATE', party });
    },
    [audioEnabled],
  );

  const handleSendPublic = useCallback(
    (party: PartyId) => {
      const curr = stateRef.current;
      playKeyClunk(audioEnabled);
      playPacketBlip(
        audioEnabled,
        curr.mallory.active && curr.mallory.trapSmallSubgroup ? 'alert' : party,
      );
      dispatch({ type: 'SEND_PUBLIC', party });
      triggerPulse(
        party === 'client' ? 'c2s' : 's2c',
        party === 'client' ? 'A = gᵃ mod p' : 'B = gᵇ mod p',
        party === 'client'
          ? (pigments.clientSecret ?? pigments.base)
          : (pigments.serverSecret ?? pigments.base),
        curr.mallory.active,
      );
    },
    [audioEnabled, pigments, triggerPulse],
  );

  const handleDeriveShared = useCallback(
    async (party: PartyId) => {
      const curr = stateRef.current;
      const machine = party === 'client' ? curr.client : curr.server;
      if (
        machine.privateKey === null ||
        machine.publicKey === null ||
        machine.receivedPeerPublic === null ||
        !machine.peerValidation?.valid ||
        machine.session !== null
      ) {
        return;
      }

      playKeyClunk(audioEnabled);
      const capturedEpoch = curr.epoch;
      const shared = modPow(
        machine.receivedPeerPublic,
        machine.privateKey,
        curr.group.p,
      );

      const clientPubView =
        party === 'client' ? machine.publicKey : machine.receivedPeerPublic;
      const serverPubView =
        party === 'client' ? machine.receivedPeerPublic : machine.publicKey;

      const derived = await deriveSessionMaterial(
        shared,
        curr.group,
        clientPubView,
        serverPubView,
      );

      if (stateRef.current.epoch !== capturedEpoch) return;
      dispatch({
        type: 'SET_DERIVED_SESSION',
        epoch: capturedEpoch,
        party,
        session: derived,
      });
    },
    [audioEnabled],
  );

  const executeAutoRun = useCallback(async () => {
    const controller = new AbortController();
    autoAbortRef.current = controller;
    setAutoRunning(true);

    const waitStep = (ms: number) =>
      new Promise<void>((resolve, reject) => {
        const timer = window.setTimeout(resolve, ms);
        controller.signal.addEventListener(
          'abort',
          () => {
            window.clearTimeout(timer);
            reject(new DOMException('Auto-Run aborted', 'AbortError'));
          },
          { once: true },
        );
      });

    try {
      const curr = stateRef.current;
      const hadRejected =
        curr.client.peerValidation?.valid === false ||
        curr.server.peerValidation?.valid === false;

      if (deriveAvailability(curr).phase === 'sharedDerived' || hadRejected) {
        dispatch({ type: 'RESET_SESSION' });
        await waitStep(180);
      }

      if (!stateRef.current.paramsAgreed) {
        handleAgreeParams();
        await waitStep(340);
      }
      if (stateRef.current.client.privateKey === null) {
        handleGeneratePrivate('client');
        await waitStep(260);
      }
      if (stateRef.current.server.privateKey === null) {
        handleGeneratePrivate('server');
        await waitStep(280);
      }
      if (stateRef.current.client.publicKey === null) {
        handleSendPublic('client');
        await waitStep(460);
      }
      if (stateRef.current.server.publicKey === null) {
        handleSendPublic('server');
        await waitStep(460);
      }
      if (
        stateRef.current.client.session === null &&
        stateRef.current.client.peerValidation?.valid
      ) {
        await handleDeriveShared('client');
        await waitStep(260);
      }
      if (
        stateRef.current.server.session === null &&
        stateRef.current.server.peerValidation?.valid
      ) {
        await handleDeriveShared('server');
      }
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        console.error('Auto-Run error:', err);
      }
    } finally {
      if (autoAbortRef.current === controller) {
        autoAbortRef.current = null;
      }
      setAutoRunning(false);
    }
  }, [
    handleAgreeParams,
    handleDeriveShared,
    handleGeneratePrivate,
    handleSendPublic,
  ]);

  const handleAutoRunClick = useCallback(() => {
    if (autoRunning) {
      cancelAutoRun();
      return;
    }
    const curr = stateRef.current;
    if (
      deriveAvailability(curr).phase === 'sharedDerived' &&
      curr.messages.length > 0
    ) {
      guardDestructive('re-run Auto-Run handshake', () => void executeAutoRun());
      return;
    }
    void executeAutoRun();
  }, [autoRunning, cancelAutoRun, executeAutoRun, guardDestructive]);

  const handleRunEveCrack = useCallback(() => {
    const curr = stateRef.current;
    const targetA = eveWireView.seenA;
    if (!curr.paramsAgreed || targetA === null) return;

    stopBsgsWorker();
    playKeyClunk(audioEnabled);

    const capturedEpoch = curr.epoch;

    setEve({
      status: 'running',
      progress: {
        phase: 'baby',
        stepsDone: 0,
        estimatedMaxSteps: 100,
        opsPerSec: 0,
      },
      result: null,
      errorMessage: null,
      crackedA: null,
      crackedB: null,
      sessions: { clean: null, clientLeg: null, serverLeg: null },
      suppressedDueToReject: false,
      decryptedFrameCount: 0,
    });

    let worker: Worker;
    try {
      worker = new Worker(
        new URL('./crypto/bsgs.worker.ts', import.meta.url),
        { type: 'module' },
      );
    } catch (err) {
      setEve((prev) => ({
        ...prev,
        status: 'error',
        progress: null,
        errorMessage:
          err instanceof Error
            ? `Failed to initialize BSGS worker: ${err.message}`
            : 'Failed to initialize BSGS Web Worker.',
      }));
      return;
    }

    bsgsWorkerRef.current = worker;

    const failWorker = (message: string) => {
      worker.terminate();
      if (bsgsWorkerRef.current === worker) {
        bsgsWorkerRef.current = null;
      }
      if (stateRef.current.epoch !== capturedEpoch) return;
      setEve((prev) => ({
        ...prev,
        status: 'error',
        progress: null,
        errorMessage: message,
      }));
    };

    worker.onerror = (ev) => {
      failWorker(ev.message || 'BSGS Web Worker crashed unexpectedly.');
    };

    worker.onmessageerror = () => {
      failWorker('Failed to deserialize BSGS Web Worker response.');
    };

    worker.onmessage = (event: MessageEvent<BsgsWorkerResponse>) => {
      const msg = event.data;
      if (msg.epoch !== stateRef.current.epoch) {
        worker.terminate();
        return;
      }
      if (msg.type === 'progress') {
        setEve((prev) => ({
          ...prev,
          status: 'running',
          progress: msg.progress,
        }));
        return;
      }
      if (msg.type === 'error') {
        failWorker(msg.message);
        return;
      }

      worker.terminate();
      if (bsgsWorkerRef.current === worker) {
        bsgsWorkerRef.current = null;
      }

      const raw = msg.result;
      const hydrated: BsgsResult =
        raw.status === 'cracked'
          ? {
              ...raw,
              exponent: BigInt(raw.exponent),
              serverExponent:
                raw.serverExponent !== undefined
                  ? BigInt(raw.serverExponent)
                  : undefined,
            }
          : raw;

      if (hydrated.status === 'cracked') {
        playPacketBlip(audioEnabled, 'alert');
        setEve((prev) => ({
          ...prev,
          status: 'done',
          progress: null,
          result: hydrated,
          errorMessage: null,
          crackedA: hydrated.exponent,
          crackedB: hydrated.serverExponent ?? null,
        }));
        return;
      }

      setEve({
        status: 'done',
        progress: null,
        result: hydrated,
        errorMessage: null,
        crackedA: null,
        crackedB: null,
        sessions: { clean: null, clientLeg: null, serverLeg: null },
        suppressedDueToReject: false,
        decryptedFrameCount: 0,
      });
    };

    const payload: BsgsWorkerRequest = {
      epoch: capturedEpoch,
      p: curr.group.p.toString(10),
      g: curr.group.g.toString(10),
      targetA: targetA.toString(10),
      targetB:
        eveWireView.mitmSpoofSeen && eveWireView.seenB !== null
          ? eveWireView.seenB.toString(10)
          : undefined,
      order: curr.group.subgroupOrder.toString(10),
      exponentMaxBits: curr.group.exponentMaxBits,
    };
    worker.postMessage(payload);
  }, [
    audioEnabled,
    eveWireView.mitmSpoofSeen,
    eveWireView.seenA,
    eveWireView.seenB,
    stopBsgsWorker,
  ]);

  const buildAndDeliverFrame = useCallback(
    async (params: {
      readonly epoch: number;
      readonly seq: number;
      readonly from: PartyId;
      readonly to: PartyId;
      readonly cipher: CipherMode;
      readonly plaintextToDeliver: string;
      readonly malloryIntercept?: WireMessageFrame['malloryIntercept'];
    }) => {
      const curr = stateRef.current;
      if (curr.epoch !== params.epoch) return;

      const senderMat =
        params.malloryIntercept !== undefined
          ? params.to === 'server'
            ? curr.mallory.serverLegSession
            : curr.mallory.clientLegSession
          : params.from === 'client'
            ? curr.client.session
            : curr.server.session;

      if (!senderMat) return;

      let frame: WireMessageFrame;
      if (params.cipher === 'aes-gcm') {
        const key =
          params.from === 'client'
            ? senderMat.clientToServerKey
            : senderMat.serverToClientKey;
        const aad = buildFrameAad(params.epoch, params.from, params.seq);
        const encrypted = await encryptAesGcm(key, params.plaintextToDeliver, aad);
        if (stateRef.current.epoch !== params.epoch) return;
        frame = {
          id: `frame-${params.epoch}-${params.seq}`,
          epoch: params.epoch,
          seq: params.seq,
          from: params.from,
          to: params.to,
          timeLabel: nowTimeLabel(),
          cipher: 'aes-gcm',
          aes: encrypted,
          malloryIntercept: params.malloryIntercept,
        };
      } else {
        const shifted = caesarShift(
          params.plaintextToDeliver,
          senderMat.caesarShiftAmount,
        );
        frame = {
          id: `frame-${params.epoch}-${params.seq}`,
          epoch: params.epoch,
          seq: params.seq,
          from: params.from,
          to: params.to,
          timeLabel: nowTimeLabel(),
          cipher: 'caesar',
          caesar: {
            ciphertext: shifted,
            shiftWasZero: senderMat.caesarShiftAmount === 0,
          },
          malloryIntercept: params.malloryIntercept,
        };
      }

      playPacketBlip(
        audioEnabled,
        params.malloryIntercept?.wasAltered ? 'alert' : params.from,
      );
      triggerPulse(
        params.from === 'client' ? 'c2s' : 's2c',
        `Frame #${params.seq}`,
        params.from === 'client'
          ? (pigments.clientShared ?? pigments.base)
          : (pigments.serverShared ?? pigments.base),
        Boolean(params.malloryIntercept),
      );
      dispatch({ type: 'DELIVER_MESSAGE_FRAME', epoch: params.epoch, frame });
    },
    [audioEnabled, pigments, triggerPulse],
  );

  const handleSendMessage = useCallback(
    async (from: PartyId, plaintext: string) => {
      if (sendInFlightRef.current) return;
      const curr = stateRef.current;
      const to: PartyId = from === 'client' ? 'server' : 'client';
      const senderSession = from === 'client' ? curr.client.session : curr.server.session;
      if (!senderSession || curr.pendingMalloryFrame !== null) return;

      sendInFlightRef.current = true;
      setSending(true);
      const capturedEpoch = curr.epoch;
      const seq = curr.nextSeq;
      const cipher = curr.cipherMode;

      try {
        if (
          curr.mallory.active &&
          curr.mallory.clientLegSession &&
          curr.mallory.serverLegSession
        ) {
          const malloryInboundLeg =
            from === 'client'
              ? curr.mallory.clientLegSession
              : curr.mallory.serverLegSession;

          let interceptedPlaintext = plaintext;
          let senderLegPreview = '';

          if (cipher === 'aes-gcm') {
            const senderKey =
              from === 'client'
                ? senderSession.clientToServerKey
                : senderSession.serverToClientKey;
            const malloryKey =
              from === 'client'
                ? malloryInboundLeg.clientToServerKey
                : malloryInboundLeg.serverToClientKey;
            const aad = buildFrameAad(capturedEpoch, from, seq);
            const legEnc = await encryptAesGcm(senderKey, plaintext, aad);
            const legDec = await decryptAesGcm(
              malloryKey,
              legEnc.ivHex,
              legEnc.ciphertextHex,
              legEnc.tagHex,
              aad,
            );
            if (stateRef.current.epoch !== capturedEpoch) return;
            interceptedPlaintext = legDec.ok ? legDec.plaintext : plaintext;
            senderLegPreview = `${legEnc.ivHex.slice(0, 8)}…|${legEnc.ciphertextHex.slice(0, 14)}…`;
          } else {
            const shifted = caesarShift(plaintext, senderSession.caesarShiftAmount);
            interceptedPlaintext = caesarShift(
              shifted,
              -malloryInboundLeg.caesarShiftAmount,
            );
            senderLegPreview = shifted;
          }

          if (curr.mallory.holdToTamper) {
            playPacketBlip(audioEnabled, 'alert');
            const pending: PendingMalloryFrame = {
              id: `hold-${capturedEpoch}-${seq}`,
              epoch: capturedEpoch,
              seq,
              from,
              to,
              cipher,
              interceptedPlaintext,
              senderLegPreview,
            };
            dispatch({ type: 'QUEUE_MALLORY_FRAME', epoch: capturedEpoch, pending });
            return;
          }

          await buildAndDeliverFrame({
            epoch: capturedEpoch,
            seq,
            from,
            to,
            cipher,
            plaintextToDeliver: interceptedPlaintext,
            malloryIntercept: {
              originalPlaintext: interceptedPlaintext,
              forwardedPlaintext: interceptedPlaintext,
              wasAltered: false,
              senderLegPreview,
            },
          });
          return;
        }

        await buildAndDeliverFrame({
          epoch: capturedEpoch,
          seq,
          from,
          to,
          cipher,
          plaintextToDeliver: plaintext,
        });
      } finally {
        sendInFlightRef.current = false;
        setSending(false);
      }
    },
    [audioEnabled, buildAndDeliverFrame],
  );

  const handleForwardMalloryFrame = useCallback(
    async (rewrittenText: string) => {
      if (sendInFlightRef.current) return;
      const pending = stateRef.current.pendingMalloryFrame;
      if (!pending) return;

      sendInFlightRef.current = true;
      setSending(true);
      try {
        await buildAndDeliverFrame({
          epoch: pending.epoch,
          seq: pending.seq,
          from: pending.from,
          to: pending.to,
          cipher: pending.cipher,
          plaintextToDeliver: rewrittenText,
          malloryIntercept: {
            originalPlaintext: pending.interceptedPlaintext,
            forwardedPlaintext: rewrittenText,
            wasAltered: rewrittenText !== pending.interceptedPlaintext,
            senderLegPreview: pending.senderLegPreview,
          },
        });
      } finally {
        sendInFlightRef.current = false;
        setSending(false);
      }
    },
    [buildAndDeliverFrame],
  );

  const handleResetRejected = useCallback(() => {
    cancelAutoRun();
    playKeyClunk(audioEnabled);
    if (stateRef.current.mallory.active && stateRef.current.mallory.trapSmallSubgroup) {
      dispatch({ type: 'SET_MALLORY_TRAP', enabled: false });
    } else {
      dispatch({ type: 'RESET_SESSION' });
    }
  }, [audioEnabled, cancelAutoRun]);

  // 48-bit sasHex strictly covers both the 4 words (bytes 0..3) AND the 15-bit identicon (bytes 4..5)
  const sasMismatch =
    state.client.session !== null &&
    state.server.session !== null &&
    state.client.session.sasHex !== state.server.session.sasHex;

  const canEveCrack = state.paramsAgreed && eveWireView.seenA !== null;

  return (
    <div className={`workbench-shell${state.homage2019 ? ' workbench-shell--2019' : ''}`}>
      {/* Top Instrument Control Bar */}
      <header className="top-bar">
        <div className="top-bar-inner">
          <div className="brand-block">
            <h1>Diffie-Hellman Workbench</h1>
            <span
              className="epoch-chip"
              title="Session epoch increments on every parameter or security state change"
            >
              Epoch #{state.epoch}
            </span>
          </div>

          <div className="control-groups">
            <div className="segmented-group" role="group" aria-label="Security tier">
              {(
                [
                  ['toy', 'Toy 11-bit'],
                  ['classroom', 'Classroom 32-bit'],
                  ['group14', 'Group 14 (2048-bit)'],
                ] as const
              ).map(([tierId, label]) => (
                <button
                  key={tierId}
                  type="button"
                  className={`seg-btn${state.tier === tierId && !state.homage2019 ? ' is-active' : ''}`}
                  onClick={() =>
                    requestGuardedAction(`switch to ${label}`, {
                      type: 'SET_TIER',
                      tier: tierId,
                    })
                  }
                >
                  {label}
                </button>
              ))}
              <button
                type="button"
                className={`seg-btn seg-btn--homage${state.homage2019 ? ' is-active' : ''}`}
                onClick={() =>
                  requestGuardedAction('activate 2019 Homage Mode', {
                    type: 'ACTIVATE_2019_MODE',
                  })
                }
                title="Homage to original 2019 project: 1000–2000 safe prime + Caesar shift"
              >
                <History size={13} /> 2019 Mode
              </button>
            </div>

            <div className="segmented-group" role="group" aria-label="Message cipher">
              <button
                type="button"
                className={`seg-btn${state.cipherMode === 'aes-gcm' ? ' is-active' : ''}`}
                onClick={() => {
                  playKeyClunk(audioEnabled);
                  dispatch({ type: 'SET_CIPHER_MODE', mode: 'aes-gcm' });
                }}
              >
                AES-256-GCM
              </button>
              <button
                type="button"
                className={`seg-btn${state.cipherMode === 'caesar' ? ' is-active' : ''}`}
                onClick={() => {
                  playKeyClunk(audioEnabled);
                  dispatch({ type: 'SET_CIPHER_MODE', mode: 'caesar' });
                }}
              >
                Caesar
              </button>
            </div>

            <div className="run-actions">
              <button
                type="button"
                className={`primary-run-btn${autoRunning ? ' is-running' : ''}`}
                onClick={handleAutoRunClick}
              >
                {autoRunning ? <Square size={13} /> : <Play size={13} />}
                <span>{autoRunning ? 'Stop' : 'Auto-Run'}</span>
              </button>
              <button
                type="button"
                className="reset-btn"
                onClick={() =>
                  requestGuardedAction('reset session', { type: 'RESET_SESSION' })
                }
                title="Reset active handshake and messages"
              >
                <RotateCcw size={13} />
                <span>Reset</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* Inline confirmation banner whenever a destructive action would discard messages */}
      {confirmDiscard && (
        <div
          className="confirm-bar"
          role="region"
          aria-live="assertive"
          aria-label="Confirm session reset"
        >
          <span>
            Proceeding to <strong>{confirmDiscard.label}</strong> discards the current session and{' '}
            <strong>
              {state.messages.length} {state.messages.length === 1 ? 'message' : 'messages'}
            </strong>
            .
          </span>
          <div className="confirm-bar-actions">
            <button
              type="button"
              className="confirm-btn confirm-btn--danger"
              onClick={() => {
                const run = confirmDiscard.onConfirm;
                setConfirmDiscard(null);
                run();
              }}
            >
              Discard &amp; Switch
            </button>
            <button
              type="button"
              className="confirm-btn"
              onClick={() => setConfirmDiscard(null)}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Main Workspace */}
      <main className="workbench-main">
        {/* 3-Column Tactile Hardware Diorama */}
        <div className="hardware-bench">
          <ClientMachine
            group={state.group}
            paramsAgreed={state.paramsAgreed}
            party={state.client}
            availability={availability}
            pigments={pigments}
            homage2019={state.homage2019}
            sasMismatch={sasMismatch}
            audioEnabled={audioEnabled}
            onToggleAudio={() => setAudioEnabled((v) => !v)}
            onAgreeParams={handleAgreeParams}
            onCycleGroup={() =>
              requestGuardedAction('load a new safe prime', {
                type: 'CYCLE_GROUP_IN_TIER',
              })
            }
            onGeneratePrivate={() =>
              requestGuardedAction('rotate Client secret key', {
                type: 'GENERATE_PRIVATE',
                party: 'client',
              })
            }
            onSendPublic={() => handleSendPublic('client')}
            onDeriveShared={() => void handleDeriveShared('client')}
            onResetRejected={handleResetRejected}
          />

          <ChannelColumn
            wireLog={state.wireLog}
            pigments={pigments}
            pulse={pulse}
            mallory={state.mallory}
            pendingMalloryFrame={state.pendingMalloryFrame}
            sending={sending}
            canVerifySas={availability.canVerifySas}
            sasVerifiedResult={state.sasVerifiedResult}
            canEveCrack={canEveCrack}
            eve={eve}
            onToggleMallory={(active) => {
              cancelAutoRun();
              playKeyClunk(audioEnabled);
              dispatch({ type: 'TOGGLE_MALLORY', active });
            }}
            onSetMalloryTrap={(enabled) => {
              cancelAutoRun();
              playKeyClunk(audioEnabled);
              dispatch({ type: 'SET_MALLORY_TRAP', enabled });
            }}
            onSetMalloryHold={(enabled) => {
              playKeyClunk(audioEnabled);
              dispatch({ type: 'SET_MALLORY_HOLD', enabled });
            }}
            onForwardMalloryFrame={(text) => void handleForwardMalloryFrame(text)}
            onVerifySas={() => {
              playKeyClunk(audioEnabled);
              dispatch({ type: 'VERIFY_SAS_OOB' });
            }}
            onRunEveCrack={handleRunEveCrack}
          />

          <ServerMachine
            group={state.group}
            paramsAgreed={state.paramsAgreed}
            party={state.server}
            availability={availability}
            pigments={pigments}
            homage2019={state.homage2019}
            sasMismatch={sasMismatch}
            busyPulse={serverBusyPulse}
            onAgreeParams={handleAgreeParams}
            onGeneratePrivate={() =>
              requestGuardedAction('rotate Server secret key', {
                type: 'GENERATE_PRIVATE',
                party: 'server',
              })
            }
            onSendPublic={() => handleSendPublic('server')}
            onDeriveShared={() => void handleDeriveShared('server')}
            onResetRejected={handleResetRejected}
          />
        </div>

        {/* Full-Width Shared Encrypted Channel Messenger */}
        <MessengerStrip
          epoch={state.epoch}
          cipherMode={state.cipherMode}
          canSendMessages={availability.canSendMessages}
          sending={sending}
          pendingMalloryHeld={state.pendingMalloryFrame !== null}
          mitmActive={state.mallory.active}
          clientSession={state.client.session}
          serverSession={state.server.session}
          eveSessions={eve.sessions}
          messages={state.messages}
          onSendMessage={(from, text) => void handleSendMessage(from, text)}
          onRerollZeroShift={(party) =>
            requestGuardedAction(
              `reroll ${party === 'client' ? 'Client' : 'Server'} secret key`,
              { type: 'GENERATE_PRIVATE', party },
            )
          }
        />

        {/* Progressive-Disclosure Deep-Dive Workbench */}
        <DeepDiveDrawer
          state={state}
          onApplyCustomGroup={(group: DHGroup) =>
            requestGuardedAction(`custom ${group.bitLength}-bit parameters`, {
              type: 'APPLY_CUSTOM_GROUP',
              group,
            })
          }
        />
      </main>

      <footer className="bench-footer">
        <span>
          Diffie-Hellman Key Exchange Workbench — Reimagined from{' '}
          <a
            href="https://github.com/kr4chinin/dh-key-exchange"
            target="_blank"
            rel="noreferrer"
          >
            kr4chinin/dh-key-exchange
          </a>
        </span>
        <span>
          Order-q safe-prime subgroup DH · Transcript-bound HKDF-SHA-256 · Web Crypto AES-256-GCM ·
          Browser BigInt educational demo (non-constant-time)
        </span>
      </footer>
    </div>
  );
}

export default App;
