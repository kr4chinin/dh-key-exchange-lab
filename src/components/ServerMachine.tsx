import React, { useState } from 'react';
import {
  AlertTriangle,
  Eye,
  EyeOff,
  KeyRound,
  Send,
  ShieldCheck,
} from 'lucide-react';
import { formatBigIntCompact } from '../crypto/bigintMath';
import type { DHGroup } from '../crypto/groups';
import type { SessionPigments } from '../crypto/pigment';
import type { ActionAvailability, PartyState } from '../state/sessionMachine';
import { SasIdenticon } from './SasIdenticon';

interface ServerMachineProps {
  readonly group: DHGroup;
  readonly paramsAgreed: boolean;
  readonly party: PartyState;
  readonly availability: ActionAvailability;
  readonly pigments: SessionPigments;
  readonly homage2019: boolean;
  readonly sasMismatch: boolean;
  readonly busyPulse: boolean;
  readonly onAgreeParams: () => void;
  readonly onGeneratePrivate: () => void;
  readonly onSendPublic: () => void;
  readonly onDeriveShared: () => void;
  readonly onResetRejected: () => void;
}

export const ServerMachine: React.FC<ServerMachineProps> = ({
  group,
  paramsAgreed,
  party,
  availability,
  pigments,
  homage2019,
  sasMismatch,
  busyPulse,
  onAgreeParams,
  onGeneratePrivate,
  onSendPublic,
  onDeriveShared,
  onResetRejected,
}) => {
  const [revealSecret, setRevealSecret] = useState(false);
  const handshakeReady = party.session !== null;
  const peerRejected = party.peerValidation !== null && !party.peerValidation.valid;

  return (
    <section
      className={`server-machine${homage2019 ? ' server-machine--homage' : ''}`}
      aria-label="Rack-mount server"
    >
      <div className="machine-header machine-header--server">
        <div className="machine-title-group">
          <span className="machine-badge machine-badge--server">4U-RACK</span>
          <h2>Rack Server</h2>
        </div>
        <span className="machine-role-note">Crypto Host</span>
      </div>

      <div className="rack-chassis">
        <div className="rack-screws" aria-hidden="true">
          <span className="rack-screw" />
          <span className="rack-unit-tag">UNIT 01 // DH-MODP HOST</span>
          <span className="rack-screw" />
        </div>

        <div className="rack-bays">
          {/* 1. Agreed Public Parameters */}
          <div className="rack-row">
            <div className="rack-row-head">
              <span className="rack-label">
                <span className={`jewel-led${paramsAgreed ? ' jewel-led--lit' : ''}`} />
                <span
                  className="pigment-chip"
                  style={{ background: paramsAgreed ? pigments.base : 'transparent' }}
                  title="Public base pigment (p, g)"
                />
                1. Agreed Params (p, g)
              </span>
              <button
                type="button"
                className={`rack-btn${availability.canAgreeParams ? ' rack-btn--ready' : ''}`}
                disabled={!availability.canAgreeParams}
                onClick={onAgreeParams}
              >
                {paramsAgreed ? 'Agreed' : 'Agree'}
              </button>
            </div>
            <div className="rack-lcd" title={`p = ${group.p.toString(10)}\ng = ${group.g.toString(10)}`}>
              {paramsAgreed ? (
                <>
                  <span>p={formatBigIntCompact(group.p, 12, 4)}</span>
                  <span className="rack-sep">|</span>
                  <span>g={group.g.toString(10)}</span>
                </>
              ) : (
                <span className="rack-muted">Awaiting open parameter broadcast</span>
              )}
            </div>
          </div>

          {/* 2. Private Secret b */}
          <div className="rack-row">
            <div className="rack-row-head">
              <span className="rack-label">
                <span className={`jewel-led${party.privateKey !== null ? ' jewel-led--lit' : ''}`} />
                <span
                  className="pigment-chip"
                  style={{ background: pigments.serverSecret ?? 'transparent' }}
                  title="Server secret pigment b"
                />
                2. Private Secret b
              </span>
              <div className="rack-row-actions">
                {party.privateKey !== null && (
                  <button
                    type="button"
                    className="rack-icon-btn"
                    onClick={() => setRevealSecret((v) => !v)}
                    aria-label={revealSecret ? 'Mask server private key' : 'Reveal server private key'}
                    title={revealSecret ? 'Mask secret b' : 'Peek secret b'}
                  >
                    {revealSecret ? <EyeOff size={12} /> : <Eye size={12} />}
                  </button>
                )}
                <button
                  type="button"
                  className={`rack-btn${paramsAgreed && party.privateKey === null ? ' rack-btn--ready' : ''}`}
                  disabled={!availability.canServerGeneratePrivate}
                  onClick={onGeneratePrivate}
                >
                  {party.privateKey === null ? 'Generate' : 'Rotate'}
                </button>
              </div>
            </div>
            <div
              className="rack-lcd"
              title={
                revealSecret && party.privateKey !== null
                  ? party.privateKey.toString(10)
                  : 'Private exponent stays strictly on Server'
              }
            >
              {party.privateKey === null ? (
                <span className="rack-muted">Local secret — never leaves Server</span>
              ) : revealSecret ? (
                <span>b = {formatBigIntCompact(party.privateKey, 18, 6)}</span>
              ) : (
                <span className="rack-masked">b = •••••••• (click eye to inspect)</span>
              )}
            </div>
          </div>

          {/* 3. Public Key B = g^b mod p */}
          <div className="rack-row">
            <div className="rack-row-head">
              <span className="rack-label">
                <span className={`jewel-led${party.publicKey !== null ? ' jewel-led--lit' : ''}`} />
                <span
                  className="pigment-chip"
                  style={{ background: pigments.serverPublic ?? 'transparent' }}
                  title="Server public mixed pigment B"
                />
                3. Public B = gᵇ mod p
              </span>
              <button
                type="button"
                className={`rack-btn${availability.canServerSendPublic ? ' rack-btn--ready' : ''}`}
                disabled={!availability.canServerSendPublic}
                onClick={onSendPublic}
              >
                <Send size={11} />
                {party.publicKey !== null ? 'Sent' : 'Send B'}
              </button>
            </div>
            <div className="rack-lcd" title={party.publicKey?.toString(10) ?? ''}>
              {party.publicKey !== null ? (
                <span>B = {formatBigIntCompact(party.publicKey, 20, 6)}</span>
              ) : (
                <span className="rack-muted">Pending private secret b</span>
              )}
            </div>
          </div>

          {/* 4. Peer Public Key Received */}
          <div className={`rack-row${peerRejected ? ' rack-row--alert' : ''}`}>
            <div className="rack-row-head">
              <span className="rack-label">
                <span
                  className={`jewel-led${
                    peerRejected
                      ? ' jewel-led--fault'
                      : party.receivedPeerPublic !== null
                        ? ' jewel-led--lit'
                        : ''
                  }`}
                />
                4. Peer Key Received
              </span>
              {party.peerValidation && (
                <span
                  className={`rack-valid-tag${party.peerValidation.valid ? ' rack-valid-tag--ok' : ' rack-valid-tag--bad'}`}
                >
                  {party.peerValidation.valid ? (
                    <>
                      <ShieldCheck size={11} />{' '}
                      {party.peerValidation.checkedSubgroup
                        ? 'Subgroup OK'
                        : 'Range OK (no order-q)'}
                    </>
                  ) : (
                    <>
                      <AlertTriangle size={11} /> Rejected
                    </>
                  )}
                </span>
              )}
            </div>
            <div className="rack-lcd" title={party.receivedPeerPublic?.toString(10) ?? ''}>
              {party.receivedPeerPublic === null ? (
                <span className="rack-muted">Waiting for Client public key A</span>
              ) : peerRejected ? (
                <div className="reject-recovery">
                  <span className="rack-alert-text">{party.peerValidation?.reason}</span>
                  <button
                    type="button"
                    className="rack-btn rack-btn--ready"
                    onClick={onResetRejected}
                  >
                    Reset Handshake
                  </button>
                </div>
              ) : (
                <span>X = {formatBigIntCompact(party.receivedPeerPublic, 20, 6)}</span>
              )}
            </div>
          </div>

          {/* 5. Shared Secret s + SAS Identicon */}
          <div className={`rack-row rack-row--secret${handshakeReady ? ' rack-row--ready' : ''}`}>
            <div className="rack-row-head">
              <span className="rack-label">
                <span className={`jewel-led${handshakeReady ? ' jewel-led--lit' : ''}`} />
                <span
                  className="pigment-chip"
                  style={{ background: pigments.serverShared ?? 'transparent' }}
                  title="Server derived shared pigment s"
                />
                5. Shared Secret s = Xᵇ mod p
              </span>
              <button
                type="button"
                className={`rack-btn${availability.canServerDeriveShared ? ' rack-btn--ready' : ''}`}
                disabled={!availability.canServerDeriveShared}
                onClick={onDeriveShared}
              >
                <KeyRound size={11} />
                {handshakeReady ? 'Derived' : 'Derive Key'}
              </button>
            </div>
            {party.session ? (
              <div className="sas-panel sas-panel--server">
                <SasIdenticon
                  grid={party.session.sasIdenticon}
                  dialect="emerald"
                  mismatch={sasMismatch}
                  label={`Server SAS identicon: ${party.session.sasWords.join(' ')}`}
                />
                <div className="sas-details">
                  <div className="rack-secret-val" title={party.session.sharedSecret.toString(10)}>
                    s = {formatBigIntCompact(party.session.sharedSecret, 16, 5)}
                  </div>
                  <div className={`sas-words sas-words--server${sasMismatch ? ' sas-words--alert' : ''}`}>
                    {party.session.sasWords.join(' ')}
                  </div>
                  <div className="sas-hex sas-hex--server">SAS {party.session.sasHex}</div>
                </div>
              </div>
            ) : (
              <div className="rack-lcd">
                <span className="rack-muted">Derives HKDF-SHA-256 keys + SAS</span>
              </div>
            )}
          </div>
        </div>

        {/* Lower Rack Bay: homage to original cascading status LEDs + drive cassettes */}
        <div className="rack-footer">
          <div className="cascade-leds" aria-label="Server status lamps">
            <span className={`cascade-lamp cascade-lamp--1${handshakeReady ? ' is-lit' : ''}`} title="Key agreement active" />
            <span
              className={`cascade-lamp cascade-lamp--2${handshakeReady ? ' is-lit' : ''}${peerRejected ? ' is-fault' : ''}`}
              title={peerRejected ? 'Peer validation fault' : 'Subgroup verified'}
            />
            <span className={`cascade-lamp cascade-lamp--3${handshakeReady ? ' is-lit' : ''}`} title="HKDF session armed" />
          </div>

          <div className="drive-cassettes" aria-hidden="true">
            {[0, 1, 2].map((idx) => (
              <div key={idx} className="cassette-bay">
                <span className="cassette-handle" />
                <span
                  className={`cassette-activity${busyPulse || handshakeReady ? ' is-active' : ''}`}
                />
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};
