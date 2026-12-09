import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Sigma,
  Sliders,
} from 'lucide-react';
import { formatBigIntCompact, modPowTrace } from '../crypto/bigintMath';
import {
  RFC_3526_GROUP_14_HEX,
  validateCustomParams,
  type CustomParamValidation,
  type DHGroup,
} from '../crypto/groups';
import type { SessionState } from '../state/sessionMachine';

interface DeepDiveDrawerProps {
  readonly state: SessionState;
  readonly onApplyCustomGroup: (group: DHGroup) => void;
}

type DrawerTab = 'trace' | 'custom';
type TraceTarget = 'clientPub' | 'serverPub' | 'clientShared' | 'serverShared';

export const DeepDiveDrawer: React.FC<DeepDiveDrawerProps> = ({
  state,
  onApplyCustomGroup,
}) => {
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<DrawerTab>('trace');
  const [traceTarget, setTraceTarget] = useState<TraceTarget>('clientPub');
  const [customP, setCustomP] = useState('1019');
  const [customG, setCustomG] = useState('2');
  const [validating, setValidating] = useState(false);
  const [customValidation, setCustomValidation] = useState<CustomParamValidation>(() =>
    validateCustomParams('1019', '2'),
  );
  const validationCacheRef = useRef<Map<string, CustomParamValidation>>(new Map());

  // Debounced & cached custom parameter validation so large prime edits never block typing.
  useEffect(() => {
    const cacheKey = `${customP.trim()}|${customG.trim()}`;
    const cached = validationCacheRef.current.get(cacheKey);
    if (cached) {
      setCustomValidation(cached);
      setValidating(false);
      return;
    }

    setValidating(true);
    const timer = window.setTimeout(() => {
      const result = validateCustomParams(customP, customG);
      if (validationCacheRef.current.size > 32) {
        validationCacheRef.current.clear();
      }
      validationCacheRef.current.set(cacheKey, result);
      setCustomValidation(result);
      setValidating(false);
    }, 260);

    return () => window.clearTimeout(timer);
  }, [customP, customG]);

  const traceComputation = useMemo(() => {
    const { group, client, server } = state;
    if (traceTarget === 'clientPub' && client.privateKey !== null) {
      return {
        label: 'Client Public Key: A = g^a mod p',
        trace: modPowTrace(group.g, client.privateKey, group.p),
      };
    }
    if (traceTarget === 'serverPub' && server.privateKey !== null) {
      return {
        label: 'Server Public Key: B = g^b mod p',
        trace: modPowTrace(group.g, server.privateKey, group.p),
      };
    }
    if (
      traceTarget === 'clientShared' &&
      client.privateKey !== null &&
      client.receivedPeerPublic !== null &&
      client.peerValidation?.valid
    ) {
      return {
        label: 'Client Shared Secret: s = Y^a mod p',
        trace: modPowTrace(client.receivedPeerPublic, client.privateKey, group.p),
      };
    }
    if (
      traceTarget === 'serverShared' &&
      server.privateKey !== null &&
      server.receivedPeerPublic !== null &&
      server.peerValidation?.valid
    ) {
      return {
        label: 'Server Shared Secret: s = X^b mod p',
        trace: modPowTrace(server.receivedPeerPublic, server.privateKey, group.p),
      };
    }
    return null;
  }, [state, traceTarget]);

  return (
    <section
      className="deep-dive-drawer"
      aria-label="Mathematical inspector and custom parameters"
    >
      <button
        type="button"
        className="drawer-toggle"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
      >
        <span className="drawer-toggle-title">
          <Sigma size={15} />
          <span>
            Deep-Dive Workbench — Binary Square-and-Multiply Trace &amp; Custom (p, g)
          </span>
        </span>
        {open ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
      </button>

      {open && (
        <div className="drawer-body">
          <div className="drawer-tabs" role="tablist" aria-label="Deep-dive inspector tabs">
            <button
              id="tab-trace"
              type="button"
              role="tab"
              aria-selected={tab === 'trace'}
              aria-controls="panel-trace"
              className={`drawer-tab${tab === 'trace' ? ' is-active' : ''}`}
              onClick={() => setTab('trace')}
            >
              <Sigma size={14} /> Formula &amp; modPow Trace
            </button>
            <button
              id="tab-custom"
              type="button"
              role="tab"
              aria-selected={tab === 'custom'}
              aria-controls="panel-custom"
              className={`drawer-tab${tab === 'custom' ? ' is-active' : ''}`}
              onClick={() => setTab('custom')}
            >
              <Sliders size={14} /> Custom (p, g) Validator
            </button>
          </div>

          {tab === 'trace' ? (
            <div
              id="panel-trace"
              role="tabpanel"
              aria-labelledby="tab-trace"
              className="trace-panel"
            >
              <div className="formula-summary">
                <div className="formula-card">
                  <div className="formula-title">Why both machines agree</div>
                  <p>
                    Client computes <code>s = Bᵃ mod p = (gᵇ)ᵃ mod p = gᵃᵇ mod p</code>. Server
                    computes <code>s = Aᵇ mod p = (gᵃ)ᵇ mod p = gᵃᵇ mod p</code>. Computing modular
                    powers takes only <strong>O(log e)</strong> squarings, whereas inverting{' '}
                    <code>gᵃ mod p</code> to recover <code>a</code> is the Discrete Logarithm
                    Problem.
                  </p>
                  <p className="formula-footnote">
                    <strong>Subgroup footnote:</strong> All built-in tiers operate in the
                    prime-order-<code>q</code> subgroup of safe prime <code>p = 2q + 1</code> (e.g.
                    RFC 3526 Group 14 uses <code>g = 2</code>, where <code>2^q ≡ 1 mod p</code>).
                    Unlike a full primitive root of order <code>2q</code>, working inside the
                    order-<code>q</code> subgroup eliminates the 1-bit Legendre parity leak on
                    secret exponents and allows strict peer validation (<code>Y^q ≡ 1 mod p</code>).
                  </p>
                </div>

                <div className="trace-selector">
                  <span className="trace-selector-label">Inspect computation:</span>
                  <div className="trace-pills">
                    {(
                      [
                        ['clientPub', 'Client A = gᵃ mod p'],
                        ['serverPub', 'Server B = gᵇ mod p'],
                        ['clientShared', 'Client s = Yᵃ mod p'],
                        ['serverShared', 'Server s = Xᵇ mod p'],
                      ] as const
                    ).map(([id, text]) => (
                      <button
                        key={id}
                        type="button"
                        className={`trace-pill${traceTarget === id ? ' is-active' : ''}`}
                        onClick={() => setTraceTarget(id)}
                      >
                        {text}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {traceComputation ? (
                <div className="trace-table-wrap">
                  <div className="trace-stats">
                    <strong>{traceComputation.label}</strong>
                    <span>
                      {traceComputation.trace.totalBits} exponent bits ·{' '}
                      {traceComputation.trace.squareCount} squarings ·{' '}
                      {traceComputation.trace.multiplyCount} multiplications →{' '}
                      <code>{formatBigIntCompact(traceComputation.trace.result, 18, 6)}</code>
                    </span>
                  </div>

                  <table className="trace-table">
                    <thead>
                      <tr>
                        <th>Step</th>
                        <th>Bit</th>
                        <th>After Square (acc² mod p)</th>
                        <th>After Multiply (× base if bit=1)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {traceComputation.trace.headSteps.map((s) => (
                        <tr key={`h-${s.stepNumber}`}>
                          <td>#{s.stepNumber}</td>
                          <td>
                            <span className={`bit-badge bit-badge--${s.bit}`}>{s.bit}</span>
                          </td>
                          <td>
                            <code>{formatBigIntCompact(s.afterSquare, 18, 6)}</code>
                          </td>
                          <td>
                            <code>{formatBigIntCompact(s.afterMultiply, 18, 6)}</code>
                          </td>
                        </tr>
                      ))}
                      {traceComputation.trace.isElided && (
                        <tr className="trace-elided-row">
                          <td colSpan={4}>
                            … {traceComputation.trace.elidedCount} interior binary steps elided to
                            keep the bench responsive …
                          </td>
                        </tr>
                      )}
                      {traceComputation.trace.tailSteps.map((s) => (
                        <tr key={`t-${s.stepNumber}`}>
                          <td>#{s.stepNumber}</td>
                          <td>
                            <span className={`bit-badge bit-badge--${s.bit}`}>{s.bit}</span>
                          </td>
                          <td>
                            <code>{formatBigIntCompact(s.afterSquare, 18, 6)}</code>
                          </td>
                          <td>
                            <code>{formatBigIntCompact(s.afterMultiply, 18, 6)}</code>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="trace-empty">
                  Generate secrets and run the handshake step above to inspect its exact binary
                  square-and-multiply trace.
                </div>
              )}
            </div>
          ) : (
            <div
              id="panel-custom"
              role="tabpanel"
              aria-labelledby="tab-custom"
              className="custom-panel"
            >
              <div className="custom-presets">
                <span>Try a teaching case:</span>
                <button
                  type="button"
                  className="trace-pill"
                  onClick={() => {
                    setCustomP('1019');
                    setCustomG('2');
                  }}
                >
                  Primitive root parity-leak (p=1019, g=2)
                </button>
                <button
                  type="button"
                  className="trace-pill"
                  onClick={() => {
                    setCustomP('1021');
                    setCustomG('10');
                  }}
                >
                  Non-safe prime (p=1021)
                </button>
                <button
                  type="button"
                  className="trace-pill"
                  onClick={() => {
                    setCustomP(`0x${RFC_3526_GROUP_14_HEX}`);
                    setCustomG('2');
                  }}
                >
                  RFC 3526 Group 14 (hex)
                </button>
              </div>

              <div className="custom-inputs">
                <label className="custom-field">
                  <span>Prime modulus p (decimal or 0x-hex, up to 2048-bit)</span>
                  <textarea
                    rows={3}
                    value={customP}
                    onChange={(e) => setCustomP(e.target.value)}
                    spellCheck={false}
                  />
                </label>
                <label className="custom-field">
                  <span>Generator g (decimal or 0x-hex)</span>
                  <input
                    type="text"
                    value={customG}
                    onChange={(e) => setCustomG(e.target.value)}
                    spellCheck={false}
                  />
                </label>
              </div>

              <div className="custom-verdicts">
                {validating ? (
                  <div className="verdict-item verdict-item--warn">
                    <span>Checking primality and subgroup order…</span>
                  </div>
                ) : (
                  <>
                    {customValidation.errors.map((err) => (
                      <div key={err} className="verdict-item verdict-item--error">
                        <AlertTriangle size={14} />
                        <span>{err}</span>
                      </div>
                    ))}
                    {customValidation.valid && customValidation.group && (
                      <div className="verdict-item verdict-item--ok">
                        <CheckCircle2 size={14} />
                        <span>{customValidation.group.summary}</span>
                      </div>
                    )}
                    {customValidation.warnings.map((warn) => (
                      <div key={warn} className="verdict-item verdict-item--warn">
                        <AlertTriangle size={14} />
                        <span>{warn}</span>
                      </div>
                    ))}
                  </>
                )}
              </div>

              <button
                type="button"
                className="custom-apply-btn"
                disabled={validating || !customValidation.valid || !customValidation.group}
                onClick={() => {
                  if (customValidation.group) {
                    onApplyCustomGroup(customValidation.group);
                    setOpen(false);
                  }
                }}
              >
                Load Custom (p, g) into Workbench
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
