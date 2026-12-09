import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Eye,
  KeyRound,
  Lock,
  RefreshCw,
  SearchCode,
  Send,
  ShieldAlert,
  ShieldCheck,
  Unlock,
} from 'lucide-react';
import {
  bruteForceCaesar,
  buildFrameAad,
  caesarShift,
  decryptAesGcm,
  flipHexByte,
  type AesDecryptResult,
  type CaesarBruteForceReport,
  type CipherMode,
  type DerivedSessionMaterial,
  type PartyId,
} from '../crypto/sessionCrypto';
import type { WireMessageFrame } from '../state/sessionMachine';
import type { EveSessionsBundle } from './ChannelColumn';

interface MessengerStripProps {
  readonly epoch: number;
  readonly cipherMode: CipherMode;
  readonly canSendMessages: boolean;
  readonly sending: boolean;
  readonly pendingMalloryHeld: boolean;
  readonly mitmActive: boolean;
  readonly clientSession: DerivedSessionMaterial | null;
  readonly serverSession: DerivedSessionMaterial | null;
  readonly eveSessions: EveSessionsBundle;
  readonly messages: readonly WireMessageFrame[];
  readonly onSendMessage: (from: PartyId, plaintext: string) => void;
  readonly onRerollZeroShift: (party: PartyId) => void;
}

interface TamperState {
  readonly kind: 'original' | 'ct' | 'tag' | 'aad';
  readonly ivHex: string;
  readonly ciphertextHex: string;
  readonly tagHex: string;
  readonly aadText: string;
  readonly verifyResult: AesDecryptResult | null;
}

function selectEveSessionForFrame(
  frame: WireMessageFrame,
  eveSessions: EveSessionsBundle,
): DerivedSessionMaterial | null {
  if (frame.malloryIntercept !== undefined) {
    // Stored wire frame is encrypted on the recipient's leg (Mallory -> recipient)
    return frame.to === 'server' ? eveSessions.serverLeg : eveSessions.clientLeg;
  }
  return eveSessions.clean;
}

const FrameCard: React.FC<{
  readonly frame: WireMessageFrame;
  readonly recipientSession: DerivedSessionMaterial | null;
  readonly eveSessions: EveSessionsBundle;
  readonly autoDecrypt: boolean;
}> = ({ frame, recipientSession, eveSessions, autoDecrypt }) => {
  const [revealed, setRevealed] = useState(autoDecrypt);
  const [decryptedResult, setDecryptedResult] = useState<AesDecryptResult | null>(null);
  const [evePlaintext, setEvePlaintext] = useState<string | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [tamper, setTamper] = useState<TamperState | null>(null);
  const [caesarReport, setCaesarReport] = useState<CaesarBruteForceReport | null>(null);

  const expectedAad = buildFrameAad(frame.epoch, frame.from, frame.seq);
  const eveSession = selectEveSessionForFrame(frame, eveSessions);

  useEffect(() => {
    if (autoDecrypt) setRevealed(true);
  }, [autoDecrypt]);

  // Pure read-time recipient decryption using recomputed expected AAD (never mutates wire frame)
  useEffect(() => {
    let cancelled = false;
    if (!revealed || !recipientSession) {
      setDecryptedResult(null);
      return;
    }

    if (frame.cipher === 'caesar' && frame.caesar) {
      const plain = caesarShift(
        frame.caesar.ciphertext,
        -recipientSession.caesarShiftAmount,
      );
      setDecryptedResult({ ok: true, plaintext: plain });
      return;
    }

    if (frame.cipher === 'aes-gcm' && frame.aes) {
      const key =
        frame.from === 'client'
          ? recipientSession.clientToServerKey
          : recipientSession.serverToClientKey;
      void decryptAesGcm(
        key,
        frame.aes.ivHex,
        frame.aes.ciphertextHex,
        frame.aes.tagHex,
        expectedAad,
      ).then((res) => {
        if (!cancelled) setDecryptedResult(res);
      });
    }

    return () => {
      cancelled = true;
    };
  }, [revealed, frame, recipientSession, expectedAad]);

  // Eve's independent wire decryption using ONLY the leg key she cracked via BSGS
  useEffect(() => {
    let cancelled = false;
    if (!eveSession) {
      setEvePlaintext(null);
      return;
    }
    if (frame.cipher === 'caesar' && frame.caesar) {
      setEvePlaintext(
        caesarShift(frame.caesar.ciphertext, -eveSession.caesarShiftAmount),
      );
      return;
    }
    if (frame.cipher === 'aes-gcm' && frame.aes) {
      const key =
        frame.from === 'client'
          ? eveSession.clientToServerKey
          : eveSession.serverToClientKey;
      void decryptAesGcm(
        key,
        frame.aes.ivHex,
        frame.aes.ciphertextHex,
        frame.aes.tagHex,
        expectedAad,
      ).then((res) => {
        if (!cancelled) {
          setEvePlaintext(res.ok ? res.plaintext : null);
        }
      });
    }
    return () => {
      cancelled = true;
    };
  }, [eveSession, frame, expectedAad]);

  async function runTamperTest(kind: 'original' | 'ct' | 'tag' | 'aad') {
    if (!frame.aes || !recipientSession) return;
    const key =
      frame.from === 'client'
        ? recipientSession.clientToServerKey
        : recipientSession.serverToClientKey;

    const ivHex = frame.aes.ivHex;
    const ciphertextHex =
      kind === 'ct' ? flipHexByte(frame.aes.ciphertextHex, 0) : frame.aes.ciphertextHex;
    const tagHex =
      kind === 'tag' ? flipHexByte(frame.aes.tagHex, 0) : frame.aes.tagHex;
    const aadText =
      kind === 'aad'
        ? expectedAad.replace(`seq:${frame.seq}`, `seq:${frame.seq + 1}`)
        : expectedAad;

    const verifyResult = await decryptAesGcm(key, ivHex, ciphertextHex, tagHex, aadText);
    setTamper({ kind, ivHex, ciphertextHex, tagHex, aadText, verifyResult });
  }

  return (
    <article
      className={`msg-card msg-card--${frame.from}${frame.malloryIntercept?.wasAltered ? ' msg-card--altered' : ''}`}
    >
      <div className="msg-card-head">
        <div className="msg-card-meta">
          <span className={`msg-sender msg-sender--${frame.from}`}>
            {frame.from === 'client' ? 'Client → Server' : 'Server → Client'}
          </span>
          <span className="msg-seq">Frame #{frame.seq}</span>
          <span className="msg-cipher-tag">
            {frame.cipher === 'aes-gcm' ? 'AES-256-GCM' : 'Caesar'}
          </span>
          {frame.caesar?.shiftWasZero && (
            <span className="msg-zero-tag">Shift=0 (Unencrypted!)</span>
          )}
          <span className="msg-time">{frame.timeLabel}</span>
        </div>

        <div className="msg-card-actions">
          <button
            type="button"
            className="msg-action-btn"
            onClick={() => setRevealed((r) => !r)}
          >
            {revealed ? <Lock size={12} /> : <Unlock size={12} />}
            <span>{revealed ? 'Hide Plaintext' : 'Decrypt'}</span>
          </button>
          <button
            type="button"
            className={`msg-action-btn${inspectorOpen ? ' is-open' : ''}`}
            onClick={() => {
              const next = !inspectorOpen;
              setInspectorOpen(next);
              if (next && frame.aes) {
                // Always reset working copy to pristine wire frame on open
                setTamper({
                  kind: 'original',
                  ivHex: frame.aes.ivHex,
                  ciphertextHex: frame.aes.ciphertextHex,
                  tagHex: frame.aes.tagHex,
                  aadText: expectedAad,
                  verifyResult: null,
                });
              }
            }}
          >
            <SearchCode size={12} />
            <span>Inspect</span>
          </button>
        </div>
      </div>

      {/* Immutable wire representation */}
      <div className="msg-wire-preview">
        <span className="msg-wire-label">On the wire:</span>
        {frame.cipher === 'aes-gcm' && frame.aes ? (
          <code className="msg-wire-hex">
            <span className="hex-iv" title="96-bit random IV">
              {frame.aes.ivHex}
            </span>
            <span className="hex-sep">|</span>
            <span className="hex-ct" title="AES-256-GCM ciphertext">
              {frame.aes.ciphertextHex || '(empty)'}
            </span>
            <span className="hex-sep">|</span>
            <span className="hex-tag" title="128-bit authentication tag">
              {frame.aes.tagHex}
            </span>
          </code>
        ) : (
          <code className="msg-wire-caesar">{frame.caesar?.ciphertext}</code>
        )}
      </div>

      {/* Pure read-time decrypted output */}
      {revealed && decryptedResult && (
        <div className={`msg-plaintext${decryptedResult.ok ? '' : ' msg-plaintext--error'}`}>
          {decryptedResult.ok ? (
            <>
              <span className="msg-plaintext-label">
                {frame.to === 'server' ? 'Server decrypted:' : 'Client decrypted:'}
              </span>
              <span className="msg-plaintext-body">{decryptedResult.plaintext}</span>
            </>
          ) : (
            <span>{decryptedResult.error}</span>
          )}
        </div>
      )}

      {/* Eve's cracked disclosure (only when Eve actually decrypted this frame) */}
      {evePlaintext !== null && (
        <div className="msg-eve-leak">
          <Eye size={13} />
          <span>
            <strong>Eve cracked off wire:</strong> “{evePlaintext}”
          </span>
        </div>
      )}

      {/* Mallory active MitM disclosure */}
      {frame.malloryIntercept && (
        <div
          className={`msg-mallory-note${frame.malloryIntercept.wasAltered ? ' msg-mallory-note--forged' : ''}`}
        >
          <ShieldAlert size={13} />
          <span>
            {frame.malloryIntercept.wasAltered ? (
              <>
                <strong>Mallory rewrote in-flight:</strong> original “
                {frame.malloryIntercept.originalPlaintext}” → forged “
                {frame.malloryIntercept.forwardedPlaintext}” (valid GCM tag under recipient’s split
                key!)
              </>
            ) : (
              <>
                <strong>Mallory read in-flight:</strong> “
                {frame.malloryIntercept.originalPlaintext}” and re-encrypted cleanly to {frame.to}.
              </>
            )}
          </span>
        </div>
      )}

      {/* Expandable Wire Frame Inspector + Non-Mutating Tamper Test */}
      {inspectorOpen && (
        <div className="frame-inspector">
          {frame.cipher === 'aes-gcm' && frame.aes ? (
            <>
              {tamper && tamper.kind !== 'original' && (
                <div className="tamper-copy-note">
                  Viewing mutated test copy — the stored wire frame above remains immutable.
                </div>
              )}
              <div className="inspector-grid">
                <div>
                  <span className="inspector-key">IV (12B / 96-bit)</span>
                  <code className="inspector-val hex-iv">{tamper?.ivHex ?? frame.aes.ivHex}</code>
                </div>
                <div>
                  <span className="inspector-key">
                    Ciphertext ({frame.aes.ciphertextHex.length / 2}B)
                  </span>
                  <code className="inspector-val hex-ct">
                    {tamper?.ciphertextHex ?? frame.aes.ciphertextHex}
                  </code>
                </div>
                <div>
                  <span className="inspector-key">GCM Auth Tag (16B / 128-bit)</span>
                  <code className="inspector-val hex-tag">{tamper?.tagHex ?? frame.aes.tagHex}</code>
                </div>
                <div>
                  <span className="inspector-key">Bound AAD (Epoch, Direction &amp; Seq)</span>
                  <code className="inspector-val">{tamper?.aadText ?? expectedAad}</code>
                </div>
              </div>

              <div className="tamper-toolbar">
                <span className="tamper-label">Test tamper on a copy:</span>
                <button
                  type="button"
                  className={`tamper-btn${tamper?.kind === 'ct' ? ' is-active' : ''}`}
                  onClick={() => void runTamperTest('ct')}
                >
                  Flip Ciphertext Byte
                </button>
                <button
                  type="button"
                  className={`tamper-btn${tamper?.kind === 'tag' ? ' is-active' : ''}`}
                  onClick={() => void runTamperTest('tag')}
                >
                  Flip Tag Byte
                </button>
                <button
                  type="button"
                  className={`tamper-btn${tamper?.kind === 'aad' ? ' is-active' : ''}`}
                  onClick={() => void runTamperTest('aad')}
                >
                  Forge AAD (seq+1)
                </button>
                <button
                  type="button"
                  className={`tamper-btn tamper-btn--verify${tamper?.kind === 'original' && tamper.verifyResult?.ok ? ' is-verified' : ''}`}
                  onClick={() => void runTamperTest('original')}
                >
                  Verify Intact Copy
                </button>
              </div>

              {tamper?.verifyResult && (
                <div
                  className={`tamper-verdict${tamper.verifyResult.ok ? ' tamper-verdict--ok' : ' tamper-verdict--bad'}`}
                >
                  {tamper.verifyResult.ok ? (
                    <>
                      <ShieldCheck size={14} />
                      <span>
                        Intact copy authenticated: “{tamper.verifyResult.plaintext}”
                      </span>
                    </>
                  ) : (
                    <>
                      <AlertTriangle size={14} />
                      <span>{tamper.verifyResult.error}</span>
                    </>
                  )}
                </div>
              )}
            </>
          ) : (
            <div className="caesar-inspector">
              <div className="caesar-inspector-head">
                <span>
                  Caesar Shift Homage Mode has no MAC/auth tag and only 26 total shifts (0–25) —
                  Eve can brute-force it regardless of DH modulus size.
                </span>
                <button
                  type="button"
                  className="tamper-btn"
                  onClick={() =>
                    setCaesarReport(bruteForceCaesar(frame.caesar?.ciphertext ?? ''))
                  }
                >
                  Eve: Brute-force all 26 shifts
                </button>
              </div>

              {caesarReport &&
                (!caesarReport.hasAsciiLetters ? (
                  <div className="tamper-verdict tamper-verdict--bad">
                    <AlertTriangle size={14} />
                    <span>
                      No ASCII A–Z letters found — classic Caesar leaves digits, symbols, and
                      non-ASCII text completely unencrypted!
                    </span>
                  </div>
                ) : (
                  <div className="caesar-crack-list">
                    {caesarReport.candidates.slice(0, 5).map((cand, i) => (
                      <div
                        key={cand.shift}
                        className={`caesar-crack-row${i === 0 ? ' is-best' : ''}`}
                      >
                        <span className="caesar-shift-badge">shift {cand.shift}</span>
                        <span className="caesar-cand-text">{cand.candidatePlaintext}</span>
                        <span className="caesar-chi">χ² {cand.chiSquared}</span>
                      </div>
                    ))}
                  </div>
                ))}
            </div>
          )}
        </div>
      )}
    </article>
  );
};

export const MessengerStrip: React.FC<MessengerStripProps> = ({
  epoch,
  cipherMode,
  canSendMessages,
  sending,
  pendingMalloryHeld,
  mitmActive,
  clientSession,
  serverSession,
  eveSessions,
  messages,
  onSendMessage,
  onRerollZeroShift,
}) => {
  const [clientDraft, setClientDraft] = useState('');
  const [serverDraft, setServerDraft] = useState('');
  const [autoDecrypt, setAutoDecrypt] = useState(false);

  const clientZeroShift =
    cipherMode === 'caesar' &&
    clientSession !== null &&
    clientSession.caesarShiftAmount === 0;
  const serverZeroShift =
    cipherMode === 'caesar' &&
    serverSession !== null &&
    serverSession.caesarShiftAmount === 0;

  const zeroShiftHit = clientZeroShift || serverZeroShift;
  const zeroShiftAffectedParty: PartyId =
    clientZeroShift ? 'client' : 'server';
  const zeroShiftScopeLabel =
    mitmActive
      ? clientZeroShift && serverZeroShift
        ? 'Both Client↔Mallory and Mallory↔Server legs have shift = 0'
        : clientZeroShift
          ? 'Client↔Mallory leg has shift = 0 (Server→Client frames are plaintext)'
          : 'Mallory↔Server leg has shift = 0 (Client→Server frames are plaintext)'
      : 'Shared secret satisfies s ≡ 0 (mod 26) — ciphertext equals plaintext';

  function submitClient(e: React.FormEvent) {
    e.preventDefault();
    const text = clientDraft.trim();
    if (!text || !canSendMessages || sending) return;
    onSendMessage('client', text);
    setClientDraft('');
  }

  function submitServer(e: React.FormEvent) {
    e.preventDefault();
    const text = serverDraft.trim();
    if (!text || !canSendMessages || sending) return;
    onSendMessage('server', text);
    setServerDraft('');
  }

  return (
    <section className="messenger-strip" aria-label="Encrypted channel messenger">
      <div className="messenger-header">
        <div className="messenger-title-block">
          <h3>Encrypted Channel Messenger</h3>
          <span className="messenger-subtitle">
            {canSendMessages
              ? cipherMode === 'aes-gcm'
                ? 'Active: HKDF-SHA-256 + direction-separated AES-256-GCM (128-bit auth tag)'
                : `Active: Caesar Homage Mode (Client shift = ${clientSession?.caesarShiftAmount ?? 0}, Server shift = ${serverSession?.caesarShiftAmount ?? 0})`
              : pendingMalloryHeld
                ? 'Frame paused inside Mallory Splice Box — forward or edit above to continue.'
                : 'Complete the 5-step handshake on both machines to unlock encrypted messaging.'}
          </span>
        </div>

        <label className="autodecrypt-toggle">
          <input
            type="checkbox"
            checked={autoDecrypt}
            onChange={(e) => setAutoDecrypt(e.target.checked)}
          />
          <span>Auto-decrypt incoming</span>
        </label>
      </div>

      {zeroShiftHit && (
        <div className="zero-shift-banner" role="alert">
          <AlertTriangle size={15} />
          <span>
            <strong>Shift = 0:</strong> {zeroShiftScopeLabel}.
          </span>
          <button
            type="button"
            className="zero-shift-btn"
            onClick={() => onRerollZeroShift(zeroShiftAffectedParty)}
          >
            <RefreshCw size={12} /> Reroll{' '}
            {zeroShiftAffectedParty === 'client' ? 'Client' : 'Server'} Secret
          </button>
        </div>
      )}

      {/* Dual compose bar: left = Client, right = Server */}
      <div className="compose-grid">
        <form className="compose-form compose-form--client" onSubmit={submitClient}>
          <label className="sr-only" htmlFor="client-msg-input">
            Client message
          </label>
          <input
            id="client-msg-input"
            type="text"
            className="compose-input compose-input--client"
            disabled={!canSendMessages || sending}
            placeholder={
              canSendMessages
                ? 'Client message (Unicode & emoji supported)…'
                : 'Derive shared key to unlock Client send…'
            }
            value={clientDraft}
            onChange={(e) => setClientDraft(e.target.value)}
          />
          <button
            type="submit"
            className="compose-btn compose-btn--client"
            disabled={!canSendMessages || sending || clientDraft.trim().length === 0}
          >
            <Send size={13} />
            <span>Encrypt &amp; Send</span>
          </button>
        </form>

        <form className="compose-form compose-form--server" onSubmit={submitServer}>
          <label className="sr-only" htmlFor="server-msg-input">
            Server message
          </label>
          <input
            id="server-msg-input"
            type="text"
            className="compose-input compose-input--server"
            disabled={!canSendMessages || sending}
            placeholder={
              canSendMessages
                ? 'Server reply…'
                : 'Derive shared key to unlock Server send…'
            }
            value={serverDraft}
            onChange={(e) => setServerDraft(e.target.value)}
          />
          <button
            type="submit"
            className="compose-btn compose-btn--server"
            disabled={!canSendMessages || sending || serverDraft.trim().length === 0}
          >
            <Send size={13} />
            <span>Encrypt &amp; Send</span>
          </button>
        </form>
      </div>

      {/* Shared chronological frame feed */}
      <div className="message-feed">
        {messages.length === 0 ? (
          <div className="message-empty">
            <KeyRound size={15} />
            <span>
              {canSendMessages
                ? 'Send a message from either machine — every frame stays immutable on the wire so you can inspect IV/ciphertext/tag and test tampering.'
                : 'No encrypted frames in this epoch yet.'}
            </span>
          </div>
        ) : (
          messages.map((frame) => (
            <FrameCard
              key={`${epoch}-${frame.id}`}
              frame={frame}
              recipientSession={frame.to === 'server' ? serverSession : clientSession}
              eveSessions={eveSessions}
              autoDecrypt={autoDecrypt}
            />
          ))
        )}
      </div>
    </section>
  );
};
