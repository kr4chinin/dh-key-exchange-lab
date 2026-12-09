import React, { useEffect, useRef, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Unlock,
  Zap,
} from 'lucide-react';
import { formatBigIntCompact } from '../crypto/bigintMath';
import type { BsgsProgress, BsgsResult } from '../crypto/bsgs';
import type { SessionPigments } from '../crypto/pigment';
import type { DerivedSessionMaterial } from '../crypto/sessionCrypto';
import type {
  ActivePacketPulse,
  MalloryState,
  PendingMalloryFrame,
  WireLogEntry,
} from '../state/sessionMachine';

export interface EveSessionsBundle {
  readonly clean: DerivedSessionMaterial | null;
  readonly clientLeg: DerivedSessionMaterial | null;
  readonly serverLeg: DerivedSessionMaterial | null;
}

export interface EveWiretapState {
  readonly status: 'idle' | 'running' | 'done' | 'error';
  readonly progress: BsgsProgress | null;
  readonly result: BsgsResult | null;
  readonly errorMessage: string | null;
  readonly crackedA: bigint | null;
  readonly crackedB: bigint | null;
  readonly sessions: EveSessionsBundle;
  readonly suppressedDueToReject: boolean;
  readonly decryptedFrameCount: number;
}

interface ChannelColumnProps {
  /**
   * Eve's strict zero-knowledge boundary: ChannelColumn NEVER receives Client's
   * or Server's private keys or session materials. Everything Eve displays or
   * cracks comes solely from the public wire transcript.
   */
  readonly wireLog: readonly WireLogEntry[];
  readonly pigments: SessionPigments;
  readonly pulse: ActivePacketPulse | null;
  readonly mallory: MalloryState;
  readonly pendingMalloryFrame: PendingMalloryFrame | null;
  readonly sending: boolean;
  readonly canVerifySas: boolean;
  readonly sasVerifiedResult: 'idle' | 'matched' | 'mismatch';
  readonly canEveCrack: boolean;
  readonly eve: EveWiretapState;
  readonly onToggleMallory: (active: boolean) => void;
  readonly onSetMalloryTrap: (enabled: boolean) => void;
  readonly onSetMalloryHold: (enabled: boolean) => void;
  readonly onForwardMalloryFrame: (rewrittenText: string) => void;
  readonly onVerifySas: () => void;
  readonly onRunEveCrack: () => void;
}

const MalloryTamperPane: React.FC<{
  readonly pending: PendingMalloryFrame;
  readonly sending: boolean;
  readonly onForward: (rewrittenText: string) => void;
}> = ({ pending, sending, onForward }) => {
  const [tamperDraft, setTamperDraft] = useState(pending.interceptedPlaintext);
  return (
    <div className="mallory-tamper-pane">
      <div className="mallory-tamper-label">
        Intercepted {pending.from} → {pending.to} (#{pending.seq}):
      </div>
      <input
        type="text"
        className="mallory-tamper-input"
        value={tamperDraft}
        onChange={(e) => setTamperDraft(e.target.value)}
        aria-label="Rewrite intercepted plaintext"
      />
      <button
        type="button"
        className="mallory-forward-btn"
        disabled={sending}
        onClick={() => onForward(tamperDraft)}
      >
        {sending ? 'Forwarding…' : 'Re-encrypt & Forward'}
      </button>
    </div>
  );
};

export const ChannelColumn: React.FC<ChannelColumnProps> = ({
  wireLog,
  pigments,
  pulse,
  mallory,
  pendingMalloryFrame,
  sending,
  canVerifySas,
  sasVerifiedResult,
  canEveCrack,
  eve,
  onToggleMallory,
  onSetMalloryTrap,
  onSetMalloryHold,
  onForwardMalloryFrame,
  onVerifySas,
  onRunEveCrack,
}) => {
  const logRef = useRef<HTMLDivElement | null>(null);
  const pinnedToBottomRef = useRef(true);

  const handleLogScroll = () => {
    const el = logRef.current;
    if (!el) return;
    pinnedToBottomRef.current =
      el.scrollHeight - el.scrollTop - el.clientHeight < 44;
  };

  useEffect(() => {
    const el = logRef.current;
    if (el && pinnedToBottomRef.current) {
      el.scrollTop = el.scrollHeight;
    }
  }, [wireLog.length]);

  const progressPct =
    eve.progress && eve.progress.estimatedMaxSteps > 0
      ? Math.min(
          99,
          Math.round((eve.progress.stepsDone / eve.progress.estimatedMaxSteps) * 100),
        )
      : 0;

  return (
    <section className="channel-column" aria-label="Open network channel and wiretap">
      {/* Integrated Optical Pigment Mix Strip (shows Mallory's spoofed pigments when spliced) */}
      <div
        className="pigment-strip"
        title="Commutative pigment analogy synchronized to live handshake"
      >
        <span className="pigment-strip-title">Pigment analogy</span>
        <div className="pigment-flow">
          <span className="pigment-node">
            <span className="pigment-swatch" style={{ background: pigments.base }} />
            <span>Base</span>
          </span>
          <span className="pigment-arrow">→</span>
          {mallory.active ? (
            <>
              <span className="pigment-node" title="Real A vs Mallory spoof M_S">
                <span
                  className="pigment-swatch"
                  style={{ background: pigments.clientPublic ?? 'transparent' }}
                />
                <span
                  className="pigment-swatch"
                  style={{ background: pigments.malloryToServer ?? 'transparent' }}
                />
                <span>A/Mₛ</span>
              </span>
              <span className="pigment-node" title="Mallory spoof M_C vs real B">
                <span
                  className="pigment-swatch"
                  style={{ background: pigments.malloryToClient ?? 'transparent' }}
                />
                <span
                  className="pigment-swatch"
                  style={{ background: pigments.serverPublic ?? 'transparent' }}
                />
                <span>M꜀/B</span>
              </span>
            </>
          ) : (
            <>
              <span className="pigment-node">
                <span
                  className="pigment-swatch"
                  style={{ background: pigments.clientPublic ?? 'transparent' }}
                />
                <span>A</span>
              </span>
              <span className="pigment-node">
                <span
                  className="pigment-swatch"
                  style={{ background: pigments.serverPublic ?? 'transparent' }}
                />
                <span>B</span>
              </span>
            </>
          )}
          <span className="pigment-arrow">→</span>
          <span className="pigment-node">
            <span
              className="pigment-swatch"
              style={{ background: pigments.clientShared ?? 'transparent' }}
            />
            <span
              className="pigment-swatch"
              style={{ background: pigments.serverShared ?? 'transparent' }}
            />
            <span>
              {pigments.clientShared && pigments.serverShared
                ? mallory.active
                  ? 'Split'
                  : 'Match'
                : 's'}
            </span>
          </span>
        </div>
      </div>

      {/* Physical Wire Conduit with animated packet & Mallory Splice Switch */}
      <div className={`wire-conduit${mallory.active ? ' wire-conduit--spliced' : ''}`}>
        <div className="wire-bus">
          <span className="wire-port wire-port--left" aria-hidden="true" />
          <svg
            className="wire-svg"
            viewBox="0 0 280 56"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            {mallory.active ? (
              <>
                <path
                  d="M 4 22 L 106 22 L 122 44"
                  fill="none"
                  stroke="#C84B31"
                  strokeWidth="3"
                  strokeDasharray="6 4"
                />
                <path
                  d="M 158 44 L 174 22 L 276 22"
                  fill="none"
                  stroke="#C84B31"
                  strokeWidth="3"
                  strokeDasharray="6 4"
                />
                <circle cx="140" cy="44" r="6" fill="#C84B31" />
              </>
            ) : (
              <>
                <line
                  x1="4"
                  y1="28"
                  x2="276"
                  y2="28"
                  stroke="#5B615A"
                  strokeWidth="3"
                  strokeDasharray="7 5"
                />
                {/* Eve's alligator-clip passive tap */}
                <path
                  d="M 140 28 L 140 54"
                  fill="none"
                  stroke="#2A2D2B"
                  strokeWidth="2.2"
                />
                <polygon points="134,25 146,25 140,35" fill="#2A2D2B" />
              </>
            )}
          </svg>
          <span className="wire-port wire-port--right" aria-hidden="true" />

          {pulse && (
            <div
              key={pulse.id}
              className={`packet-pulse packet-pulse--${pulse.direction}${pulse.intercepted ? ' packet-pulse--mitm' : ''}`}
            >
              <span
                className="packet-dot"
                style={{ background: pulse.swatchColor }}
              />
              <span>{pulse.label}</span>
            </div>
          )}
        </div>

        {/* Mallory Physical Splice Switch */}
        <div className="splice-control">
          <button
            type="button"
            className={`splice-switch${mallory.active ? ' splice-switch--on' : ''}`}
            onClick={() => onToggleMallory(!mallory.active)}
            aria-pressed={mallory.active}
          >
            <Zap size={13} />
            <span>
              {mallory.active ? 'Mallory Spliced (Active MitM)' : 'Splice Mallory (MitM)'}
            </span>
          </button>
        </div>

        {/* Mallory's Spliced Intercept Box */}
        {mallory.active && (
          <div className="mallory-box" role="region" aria-label="Mallory active MitM splice box">
            <div className="mallory-header">
              <span className="mallory-title">
                <AlertOctagon size={13} /> Mallory Splice Box
              </span>
              <span className="mallory-leg-status">
                {mallory.clientLegSession && mallory.serverLegSession
                  ? '2 split keys held'
                  : mallory.trapSmallSubgroup
                    ? 'Trap armed'
                    : 'Waiting on exchange'}
              </span>
            </div>

            <div className="mallory-modes">
              <button
                type="button"
                className={`mallory-mode-btn${!mallory.trapSmallSubgroup ? ' is-selected' : ''}`}
                onClick={() => onSetMalloryTrap(false)}
              >
                Spoof M = gᵐ
              </button>
              <button
                type="button"
                className={`mallory-mode-btn${mallory.trapSmallSubgroup ? ' is-selected' : ''}`}
                onClick={() => onSetMalloryTrap(true)}
              >
                Trap Y = p−1
              </button>
            </div>

            {!mallory.trapSmallSubgroup && (
              <label className="mallory-hold-toggle">
                <input
                  type="checkbox"
                  checked={mallory.holdToTamper}
                  onChange={(e) => onSetMalloryHold(e.target.checked)}
                />
                <span>Hold messages to rewrite in-flight</span>
              </label>
            )}

            {mallory.clientLegSession && mallory.serverLegSession && (
              <div className="mallory-keys-mini">
                <div>
                  <span>C↔M:</span>{' '}
                  <code>{formatBigIntCompact(mallory.clientLegSession.sharedSecret, 10, 4)}</code>
                </div>
                <div>
                  <span>M↔S:</span>{' '}
                  <code>{formatBigIntCompact(mallory.serverLegSession.sharedSecret, 10, 4)}</code>
                </div>
              </div>
            )}

            {pendingMalloryFrame && (
              <MalloryTamperPane
                key={pendingMalloryFrame.id}
                pending={pendingMalloryFrame}
                sending={sending}
                onForward={onForwardMalloryFrame}
              />
            )}
          </div>
        )}
      </div>

      {/* Out-of-Band SAS Verification Strip */}
      {canVerifySas && (
        <div
          className={`sas-verify-strip${
            sasVerifiedResult === 'matched'
              ? ' sas-verify-strip--ok'
              : sasVerifiedResult === 'mismatch'
                ? ' sas-verify-strip--bad'
                : ''
          }`}
        >
          {sasVerifiedResult === 'idle' ? (
            <button type="button" className="sas-verify-btn" onClick={onVerifySas}>
              <ShieldCheck size={14} /> Compare SAS Out-of-Band
            </button>
          ) : sasVerifiedResult === 'matched' ? (
            <div className="sas-verify-result">
              <CheckCircle2 size={15} />
              <span>SAS Match Verified — No MitM</span>
            </div>
          ) : (
            <div className="sas-verify-result">
              <ShieldAlert size={15} />
              <span>SAS Mismatch! Active MitM Detected</span>
            </div>
          )}
        </div>
      )}

      {/* Eve — Strictly Read-Only Passive Wiretap Notebook */}
      <div className="eve-notebook" role="region" aria-label="Eve passive wiretap notebook">
        <div className="eve-header">
          <span className="eve-title">
            <Radio size={13} /> Eve — Wiretap Log
          </span>
          <span className="eve-badge">Read-only</span>
        </div>

        <div
          className="wire-transcript"
          ref={logRef}
          onScroll={handleLogScroll}
          aria-live="polite"
        >
          {wireLog.length === 0 ? (
            <div className="wire-empty">
              Channel silent. Public traffic (p, g, A, B, ciphertexts) appears here as it crosses
              the wire.
            </div>
          ) : (
            wireLog.map((entry) => (
              <div
                key={entry.id}
                className={`wire-entry wire-entry--${entry.kind.toLowerCase()}${entry.alert ? ' wire-entry--alert' : ''}`}
              >
                <div className="wire-entry-top">
                  <span className="wire-tag">{entry.kind}</span>
                  <span className="wire-time">{entry.timeLabel}</span>
                </div>
                <div className="wire-headline">{entry.headline}</div>
                <div
                  className="wire-detail"
                  title={entry.publicValue ? entry.publicValue.toString(10) : entry.detail}
                >
                  {entry.detail}
                </div>
              </div>
            ))
          )}
        </div>

        {/* Eve's Discrete Log Cryptanalysis (BSGS Worker) */}
        <div className="eve-crack-panel">
          <div className="eve-crack-head">
            <span className="eve-crack-title">
              <Cpu size={13} /> Discrete Log Attack (BSGS)
            </span>
            <button
              type="button"
              className="eve-crack-btn"
              disabled={!canEveCrack || eve.status === 'running'}
              onClick={onRunEveCrack}
            >
              {eve.status === 'running'
                ? 'Solving…'
                : eve.status === 'error'
                  ? 'Retry BSGS'
                  : eve.result
                    ? 'Re-run BSGS'
                    : 'Crack a from A'}
            </button>
          </div>

          {eve.status === 'running' && (
            <div className="eve-progress">
              <div className="eve-progress-bar">
                <div className="eve-progress-fill" style={{ width: `${progressPct}%` }} />
              </div>
              <div className="eve-progress-meta">
                <span>
                  {eve.progress?.phase === 'giant' ? 'Giant steps' : 'Baby steps'}:{' '}
                  {eve.progress?.stepsDone.toLocaleString() ?? 0}
                </span>
                <span>{eve.progress?.opsPerSec.toLocaleString() ?? '—'} ops/s</span>
              </div>
            </div>
          )}

          {eve.status === 'error' && (
            <div className="eve-result eve-result--cracked" role="alert">
              <div className="eve-result-title">
                <AlertTriangle size={13} /> BSGS Worker Error
              </div>
              <div className="eve-result-meta">
                {eve.errorMessage ?? 'Worker terminated unexpectedly. Click Retry BSGS.'}
              </div>
            </div>
          )}

          {eve.result?.status === 'cracked' && (
            <div className="eve-result eve-result--cracked">
              <div className="eve-result-title">
                <Unlock size={13} /> Recovered a ={' '}
                <code>{formatBigIntCompact(eve.result.exponent, 14, 5)}</code>
                {eve.result.serverExponent !== undefined && (
                  <>
                    {' '}
                    &amp; b ={' '}
                    <code>{formatBigIntCompact(eve.result.serverExponent, 14, 5)}</code>
                  </>
                )}
              </div>
              <div className="eve-result-meta">
                Solver: {eve.result.stepsDone.toLocaleString()} steps in{' '}
                {eve.result.elapsedMs < 1
                  ? '<1 ms'
                  : `${eve.result.elapsedMs.toFixed(0)} ms`}{' '}
                ({eve.result.opsPerSec.toLocaleString()} ops/s)
              </div>

              {eve.suppressedDueToReject ? (
                <div className="eve-result-compromise">
                  Peer key validation rejected a trap key — no session was established to decrypt.
                </div>
              ) : eve.sessions.clean ? (
                <div className="eve-result-compromise">
                  Eve computed s = Bᵃ mod p ={' '}
                  <code>{formatBigIntCompact(eve.sessions.clean.sharedSecret, 12, 4)}</code> and
                  derived identical HKDF keys.
                  {eve.decryptedFrameCount > 0 && (
                    <>
                      {' '}
                      Decrypted {eve.decryptedFrameCount} wire{' '}
                      {eve.decryptedFrameCount === 1 ? 'frame' : 'frames'}.
                    </>
                  )}
                </div>
              ) : eve.sessions.clientLeg || eve.sessions.serverLeg ? (
                <div className="eve-result-compromise">
                  Spliced wire cracked:{' '}
                  {eve.sessions.clientLeg && (
                    <>
                      s_CM = M꜀ᵃ ={' '}
                      <code>
                        {formatBigIntCompact(eve.sessions.clientLeg.sharedSecret, 10, 4)}
                      </code>
                    </>
                  )}
                  {eve.sessions.clientLeg && eve.sessions.serverLeg && ' · '}
                  {eve.sessions.serverLeg && (
                    <>
                      s_MS = Mₛᵇ ={' '}
                      <code>
                        {formatBigIntCompact(eve.sessions.serverLeg.sharedSecret, 10, 4)}
                      </code>
                    </>
                  )}
                  {eve.decryptedFrameCount > 0 && (
                    <>
                      . Decrypted {eve.decryptedFrameCount} wire{' '}
                      {eve.decryptedFrameCount === 1 ? 'frame' : 'frames'}.
                    </>
                  )}
                </div>
              ) : (
                <div className="eve-result-compromise">
                  Waiting for peer public key B to cross the wire to compute s = Bᵃ mod p.
                </div>
              )}
            </div>
          )}

          {eve.result?.status === 'infeasible' && (
            <div className="eve-result eve-result--safe">
              <div className="eve-result-title">
                <ShieldCheck size={13} /> Discrete Log Intractable ({eve.result.bitLength}-bit)
              </div>
              <div className="eve-result-meta">
                Measured: {eve.result.measuredOpsPerSec.toLocaleString()} mod-mul/s ·{' '}
                {eve.result.genericBoundLabel}: {eve.result.genericBsgsStepsText} →{' '}
                <strong>{eve.result.genericBsgsEtaText}</strong>
              </div>
              <div className="eve-result-nfs">{eve.result.nfsNote}</div>
            </div>
          )}

          {eve.result?.status === 'not-found' && (
            <div className="eve-result eve-result--safe">
              No solution found within subgroup order ({eve.result.stepsDone.toLocaleString()}{' '}
              steps).
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
