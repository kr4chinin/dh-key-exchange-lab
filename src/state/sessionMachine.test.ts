import { describe, expect, it } from 'vitest';
import {
  createInitialSessionState,
  deriveAvailability,
  deriveHandshakePhase,
  sessionReducer,
} from './sessionMachine';
import { modPow } from '../crypto/bigintMath';
import { deriveSessionMaterial } from '../crypto/sessionCrypto';

describe('sessionMachine epoch & phase invariants', () => {
  it('progresses cleanly through all handshake phases and rejects stale epochs', async () => {
    let s = createInitialSessionState('toy', 'aes-gcm');
    expect(deriveHandshakePhase(s)).toBe('idle');

    s = sessionReducer(s, { type: 'AGREE_PARAMS' });
    expect(deriveHandshakePhase(s)).toBe('paramsAgreed');

    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'client' });
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'server' });
    expect(deriveHandshakePhase(s)).toBe('privatesReady');

    s = sessionReducer(s, { type: 'SEND_PUBLIC', party: 'client' });
    s = sessionReducer(s, { type: 'SEND_PUBLIC', party: 'server' });
    expect(deriveHandshakePhase(s)).toBe('publicsExchanged');

    const shared = modPow(s.client.receivedPeerPublic!, s.client.privateKey!, s.group.p);
    const cMat = await deriveSessionMaterial(shared, s.group, s.client.publicKey!, s.server.publicKey!);
    const sMat = await deriveSessionMaterial(shared, s.group, s.client.publicKey!, s.server.publicKey!);

    // Stale epoch must be ignored
    const ignored = sessionReducer(s, {
      type: 'SET_DERIVED_SESSION',
      epoch: s.epoch - 1,
      party: 'client',
      session: cMat,
    });
    expect(ignored.client.session).toBeNull();

    s = sessionReducer(s, {
      type: 'SET_DERIVED_SESSION',
      epoch: s.epoch,
      party: 'client',
      session: cMat,
    });
    s = sessionReducer(s, {
      type: 'SET_DERIVED_SESSION',
      epoch: s.epoch,
      party: 'server',
      session: sMat,
    });
    expect(deriveHandshakePhase(s)).toBe('sharedDerived');
    expect(deriveAvailability(s).canSendMessages).toBe(true);

    // Out-of-band SAS verification matches on clean channel
    s = sessionReducer(s, { type: 'VERIFY_SAS_OOB' });
    expect(s.sasVerifiedResult).toBe('matched');

    // Toggling Mallory mid-session increments epoch and forces re-handshake
    const prevEpoch = s.epoch;
    s = sessionReducer(s, { type: 'TOGGLE_MALLORY', active: true });
    expect(s.epoch).toBe(prevEpoch + 1);
    expect(deriveHandshakePhase(s)).toBe('paramsAgreed');
    expect(s.client.session).toBeNull();
    expect(s.server.session).toBeNull();
  });

  it('catches Mallory small-subgroup trap (Y = p - 1) and blocks key derivation', () => {
    let s = createInitialSessionState('toy', 'aes-gcm');
    s = sessionReducer(s, { type: 'AGREE_PARAMS' });
    s = sessionReducer(s, { type: 'TOGGLE_MALLORY', active: true });
    s = sessionReducer(s, { type: 'SET_MALLORY_TRAP', enabled: true });
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'client' });
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'server' });
    s = sessionReducer(s, { type: 'SEND_PUBLIC', party: 'client' });

    expect(s.server.receivedPeerPublic).toBe(s.group.p - 1n);
    expect(s.server.peerValidation?.valid).toBe(false);
    expect(s.server.peerValidation?.code).toBe('trivial-order');
    expect(deriveAvailability(s).canServerDeriveShared).toBe(false);
  });

  it('invalidates downstream session when a party rotates its private key after public exchange', () => {
    let s = createInitialSessionState('toy', 'aes-gcm');
    s = sessionReducer(s, { type: 'AGREE_PARAMS' });
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'client' });
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'server' });
    s = sessionReducer(s, { type: 'SEND_PUBLIC', party: 'client' });

    const beforeEpoch = s.epoch;
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'client' });
    expect(s.epoch).toBe(beforeEpoch + 1);
    expect(s.client.publicKey).toBeNull();
    expect(s.server.receivedPeerPublic).toBeNull();
    expect(s.server.privateKey).not.toBeNull();
  });

  it('rejects duplicate seq/id frames and prevents overwriting held Mallory frames (I1)', () => {
    let s = createInitialSessionState('toy', 'aes-gcm');
    s = sessionReducer(s, { type: 'AGREE_PARAMS' });
    s = sessionReducer(s, { type: 'TOGGLE_MALLORY', active: true });

    const pending1 = {
      id: `hold-${s.epoch}-1`,
      epoch: s.epoch,
      seq: 1,
      from: 'client' as const,
      to: 'server' as const,
      cipher: 'caesar' as const,
      interceptedPlaintext: 'first',
      senderLegPreview: 'first',
    };
    const pending2 = { ...pending1, id: `hold-${s.epoch}-1b`, interceptedPlaintext: 'overwrite' };

    s = sessionReducer(s, { type: 'QUEUE_MALLORY_FRAME', epoch: s.epoch, pending: pending1 });
    s = sessionReducer(s, { type: 'QUEUE_MALLORY_FRAME', epoch: s.epoch, pending: pending2 });
    expect(s.pendingMalloryFrame?.interceptedPlaintext).toBe('first');

    const frame1 = {
      id: `frame-${s.epoch}-1`,
      epoch: s.epoch,
      seq: 1,
      from: 'client' as const,
      to: 'server' as const,
      timeLabel: '12:00:00',
      cipher: 'caesar' as const,
      caesar: { ciphertext: 'abc', shiftWasZero: false },
    };
    s = sessionReducer(s, { type: 'DELIVER_MESSAGE_FRAME', epoch: s.epoch, frame: frame1 });
    expect(s.messages.length).toBe(1);
    expect(s.nextSeq).toBe(2);

    // Duplicate seq=1 or duplicate id must be rejected
    const dup = sessionReducer(s, { type: 'DELIVER_MESSAGE_FRAME', epoch: s.epoch, frame: frame1 });
    expect(dup.messages.length).toBe(1);
  });

  it('records publicValue and wireRole on MALLORY_SPOOF entries so Eve stays purely wire-driven (C2)', () => {
    let s = createInitialSessionState('toy', 'aes-gcm');
    s = sessionReducer(s, { type: 'AGREE_PARAMS' });
    s = sessionReducer(s, { type: 'TOGGLE_MALLORY', active: true });
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'client' });
    s = sessionReducer(s, { type: 'GENERATE_PRIVATE', party: 'server' });
    s = sessionReducer(s, { type: 'SEND_PUBLIC', party: 'client' });
    s = sessionReducer(s, { type: 'SEND_PUBLIC', party: 'server' });

    const spoofToServer = s.wireLog.find((e) => e.wireRole === 'mallory-to-server');
    const spoofToClient = s.wireLog.find((e) => e.wireRole === 'mallory-to-client');
    expect(spoofToServer?.publicValue).toBe(s.mallory.publicForServerLeg);
    expect(spoofToClient?.publicValue).toBe(s.mallory.publicForClientLeg);
  });
});
