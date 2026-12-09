import React, { useState } from 'react';
import {
  AlertTriangle,
  Eye,
  EyeOff,
  KeyRound,
  Power,
  RefreshCw,
  Send,
  ShieldCheck,
  Volume2,
  VolumeX,
} from 'lucide-react';
import { formatBigIntCompact } from '../crypto/bigintMath';
import type { DHGroup } from '../crypto/groups';
import type { SessionPigments } from '../crypto/pigment';
import type { ActionAvailability, PartyState } from '../state/sessionMachine';
import { SasIdenticon } from './SasIdenticon';

interface ClientMachineProps {
  readonly group: DHGroup;
  readonly paramsAgreed: boolean;
  readonly party: PartyState;
  readonly availability: ActionAvailability;
  readonly pigments: SessionPigments;
  readonly homage2019: boolean;
  readonly sasMismatch: boolean;
  readonly audioEnabled: boolean;
  readonly onToggleAudio: () => void;
  readonly onAgreeParams: () => void;
  readonly onCycleGroup: () => void;
  readonly onGeneratePrivate: () => void;
  readonly onSendPublic: () => void;
  readonly onDeriveShared: () => void;
  readonly onResetRejected: () => void;
}

export const ClientMachine: React.FC<ClientMachineProps> = ({
  group,
  paramsAgreed,
  party,
  availability,
  pigments,
  homage2019,
  sasMismatch,
  audioEnabled,
  onToggleAudio,
  onAgreeParams,
  onCycleGroup,
  onGeneratePrivate,
  onSendPublic,
  onDeriveShared,
  onResetRejected,
}) => {
  const [revealSecret, setRevealSecret] = useState(false);
  const handshakeReady = party.session !== null;
  const canCyclePrime = group.id === 'toy' || group.id === 'classroom';

  return (
    <section
      className={`client-machine${homage2019 ? ' client-machine--homage' : ''}`}
      aria-label="Client workstation"
    >
      <div className="machine-header machine-header--client">
        <div className="machine-title-group">
          <span className="machine-badge machine-badge--client">PC-84</span>
          <h2>Client Workstation</h2>
        </div>
        <span className="machine-role-note">CRT Terminal</span>
      </div>

      <div className="crt-bezel">
        <div className="crt-glass">
          <div className="crt-status-strip">
            <span className="crt-status-item">
              <span className={`crt-dot${paramsAgreed ? ' crt-dot--lit' : ''}`} />
              {handshakeReady
                ? 'LINK ENCRYPTED'
                : party.peerValidation && !party.peerValidation.valid
                  ? 'PEER KEY REJECTED'
                  : paramsAgreed
                    ? 'HANDSHAKE ACTIVE'
                    : 'AWAITING PARAMS'}
            </span>
            <span className="crt-status-meta">{group.bitLength}-bit</span>
          </div>

          <div className="crt-registers">
            {/* 1. Agreed Public Parameters (p, g) */}
            <div className="crt-row">
              <div className="crt-row-head">
                <span className="crt-label">
                  <span
                    className="pigment-chip"
                    style={{ background: paramsAgreed ? pigments.base : 'transparent' }}
                    title="Public base pigment (p, g)"
                  />
                  1. Agreed Params (p, g)
                </span>
                <div className="crt-row-actions">
                  {canCyclePrime && (
                    <button
                      type="button"
                      className="crt-icon-btn"
                      onClick={onCycleGroup}
                      title="Load another safe prime in this tier"
                      aria-label="Load another safe prime"
                    >
                      <RefreshCw size={12} />
                    </button>
                  )}
                  <button
                    type="button"
                    className={`crt-btn${availability.canAgreeParams ? ' crt-btn--primary' : ''}`}
                    disabled={!availability.canAgreeParams}
                    onClick={onAgreeParams}
                  >
                    {paramsAgreed ? 'Agreed' : 'Agree (p, g)'}
                  </button>
                </div>
              </div>
              <div className="crt-value" title={`p = ${group.p.toString(10)}\ng = ${group.g.toString(10)}`}>
                {paramsAgreed ? (
                  <>
                    <span>p={formatBigIntCompact(group.p, 12, 4)}</span>
                    <span className="crt-sep">|</span>
                    <span>g={group.g.toString(10)}</span>
                  </>
                ) : (
                  <span className="crt-muted">
                    Queued: p={formatBigIntCompact(group.p, 11, 4)}, g={group.g.toString(10)}
                  </span>
                )}
              </div>
            </div>

            {/* 2. Private Secret a (never transmitted) */}
            <div className="crt-row">
              <div className="crt-row-head">
                <span className="crt-label">
                  <span
                    className="pigment-chip"
                    style={{
                      background: pigments.clientSecret ?? 'transparent',
                    }}
                    title="Client secret pigment a"
                  />
                  2. Private Secret a
                </span>
                <div className="crt-row-actions">
                  {party.privateKey !== null && (
                    <button
                      type="button"
                      className="crt-icon-btn"
                      onClick={() => setRevealSecret((v) => !v)}
                      aria-label={revealSecret ? 'Mask client private key' : 'Reveal client private key'}
                      title={revealSecret ? 'Mask secret a' : 'Peek secret a'}
                    >
                      {revealSecret ? <EyeOff size={12} /> : <Eye size={12} />}
                    </button>
                  )}
                  <button
                    type="button"
                    className={`crt-btn${paramsAgreed && party.privateKey === null ? ' crt-btn--primary' : ''}`}
                    disabled={!availability.canClientGeneratePrivate}
                    onClick={onGeneratePrivate}
                  >
                    {party.privateKey === null ? 'Generate' : 'Rotate'}
                  </button>
                </div>
              </div>
              <div
                className="crt-value"
                title={
                  revealSecret && party.privateKey !== null
                    ? party.privateKey.toString(10)
                    : 'Private exponent stays strictly on Client'
                }
              >
                {party.privateKey === null ? (
                  <span className="crt-muted">Local secret — never leaves Client</span>
                ) : revealSecret ? (
                  <span>a = {formatBigIntCompact(party.privateKey, 18, 6)}</span>
                ) : (
                  <span className="crt-masked">a = •••••••• (click eye to inspect)</span>
                )}
              </div>
            </div>

            {/* 3. Own Public Key A = g^a mod p */}
            <div className="crt-row">
              <div className="crt-row-head">
                <span className="crt-label">
                  <span
                    className="pigment-chip"
                    style={{
                      background: pigments.clientPublic ?? 'transparent',
                    }}
                    title="Client public mixed pigment A"
                  />
                  3. Public A = gᵃ mod p
                </span>
                <button
                  type="button"
                  className={`crt-btn${availability.canClientSendPublic ? ' crt-btn--primary' : ''}`}
                  disabled={!availability.canClientSendPublic}
                  onClick={onSendPublic}
                >
                  <Send size={11} />
                  {party.publicKey !== null ? 'Sent' : 'Send A'}
                </button>
              </div>
              <div className="crt-value" title={party.publicKey?.toString(10) ?? ''}>
                {party.publicKey !== null ? (
                  <span>A = {formatBigIntCompact(party.publicKey, 20, 6)}</span>
                ) : (
                  <span className="crt-muted">Pending private secret a</span>
                )}
              </div>
            </div>

            {/* 4. Peer Public Key Received */}
            <div
              className={`crt-row${party.peerValidation && !party.peerValidation.valid ? ' crt-row--alert' : ''}`}
            >
              <div className="crt-row-head">
                <span className="crt-label">4. Peer Key Received</span>
                {party.peerValidation && (
                  <span
                    className={`crt-valid-tag${party.peerValidation.valid ? ' crt-valid-tag--ok' : ' crt-valid-tag--bad'}`}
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
              <div className="crt-value" title={party.receivedPeerPublic?.toString(10) ?? ''}>
                {party.receivedPeerPublic === null ? (
                  <span className="crt-muted">Waiting for Server public key B</span>
                ) : party.peerValidation && !party.peerValidation.valid ? (
                  <div className="reject-recovery">
                    <span className="crt-alert-text">{party.peerValidation.reason}</span>
                    <button
                      type="button"
                      className="crt-btn crt-btn--primary"
                      onClick={onResetRejected}
                    >
                      Reset Handshake
                    </button>
                  </div>
                ) : (
                  <span>Y = {formatBigIntCompact(party.receivedPeerPublic, 20, 6)}</span>
                )}
              </div>
            </div>

            {/* 5. Shared Secret s + SAS Identicon */}
            <div className={`crt-row crt-row--secret${handshakeReady ? ' crt-row--ready' : ''}`}>
              <div className="crt-row-head">
                <span className="crt-label">
                  <span
                    className="pigment-chip"
                    style={{
                      background: pigments.clientShared ?? 'transparent',
                    }}
                    title="Client derived shared pigment s"
                  />
                  5. Shared Secret s = Yᵃ mod p
                </span>
                <button
                  type="button"
                  className={`crt-btn${availability.canClientDeriveShared ? ' crt-btn--primary' : ''}`}
                  disabled={!availability.canClientDeriveShared}
                  onClick={onDeriveShared}
                >
                  <KeyRound size={11} />
                  {handshakeReady ? 'Derived' : 'Derive Key'}
                </button>
              </div>
              {party.session ? (
                <div className="sas-panel sas-panel--client">
                  <SasIdenticon
                    grid={party.session.sasIdenticon}
                    dialect="amber"
                    mismatch={sasMismatch}
                    label={`Client SAS identicon: ${party.session.sasWords.join(' ')}`}
                  />
                  <div className="sas-details">
                    <div className="crt-secret-val" title={party.session.sharedSecret.toString(10)}>
                      s = {formatBigIntCompact(party.session.sharedSecret, 16, 5)}
                    </div>
                    <div className={`sas-words${sasMismatch ? ' sas-words--alert' : ''}`}>
                      {party.session.sasWords.join(' ')}
                    </div>
                    <div className="sas-hex">SAS {party.session.sasHex}</div>
                  </div>
                </div>
              ) : (
                <div className="crt-value">
                  <span className="crt-muted">Derives HKDF-SHA-256 keys + SAS</span>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* CRT bezel chin: speaker audio toggle, cartridge label, power LED */}
        <div className="crt-chin">
          <button
            type="button"
            className={`speaker-grille${audioEnabled ? ' speaker-grille--on' : ''}`}
            onClick={onToggleAudio}
            aria-pressed={audioEnabled}
            title={audioEnabled ? 'Mute tactile hardware audio' : 'Enable subtle tactile hardware audio'}
          >
            <span className="speaker-slots" aria-hidden="true">
              <span />
              <span />
              <span />
              <span />
              <span />
            </span>
            <span className="speaker-label">
              {audioEnabled ? <Volume2 size={12} /> : <VolumeX size={12} />}
              <span>{audioEnabled ? 'Audio On' : 'Muted'}</span>
            </span>
          </button>

          <div className="cartridge-slot" title="Loaded parameter cartridge">
            <span className="cartridge-slit" />
            <span className="cartridge-code">
              {homage2019 ? '2019-HOMAGE' : group.cartridgeCode}
            </span>
          </div>

          <div className="power-module" title={handshakeReady ? 'Secure session active' : 'Standby'}>
            <span className={`power-led${handshakeReady ? ' power-led--lit' : ''}`} />
            <span className="power-switch">
              <Power size={13} className={handshakeReady ? 'power-icon--lit' : ''} />
            </span>
          </div>
        </div>
      </div>
    </section>
  );
};
