import React from 'react';

interface SasIdenticonProps {
  readonly grid: readonly (readonly boolean[])[];
  readonly dialect: 'amber' | 'emerald';
  readonly mismatch?: boolean;
  readonly label: string;
}

/**
 * Renders the 5x5 symmetric SAS identicon in each machine's own hardware
 * dialect: warm amber phosphor pixels on the Client CRT, jewel emerald LED
 * cells on the Server rack chassis. Pulses warning-amber on mismatch.
 */
export const SasIdenticon: React.FC<SasIdenticonProps> = ({
  grid,
  dialect,
  mismatch = false,
  label,
}) => {
  const litFill = mismatch
    ? '#E5674A'
    : dialect === 'amber'
      ? '#F2BE49'
      : '#4EE28A';
  const dimFill =
    dialect === 'amber'
      ? 'rgba(242, 190, 73, 0.12)'
      : 'rgba(78, 226, 138, 0.11)';

  return (
    <svg
      className={`sas-identicon sas-identicon--${dialect}${mismatch ? ' sas-identicon--mismatch' : ''}`}
      viewBox="0 0 54 54"
      width="44"
      height="44"
      role="img"
      aria-label={label}
    >
      <rect
        x="1"
        y="1"
        width="52"
        height="52"
        rx="5"
        fill={dialect === 'amber' ? '#070D09' : '#1B1F1C'}
        stroke={mismatch ? '#E5674A' : dialect === 'amber' ? 'rgba(242,190,73,0.45)' : 'rgba(78,226,138,0.42)'}
        strokeWidth="1.5"
      />
      {grid.map((row, rIdx) =>
        row.map((lit, cIdx) => (
          <rect
            key={`${rIdx}-${cIdx}`}
            x={5 + cIdx * 9}
            y={5 + rIdx * 9}
            width="7.2"
            height="7.2"
            rx={dialect === 'amber' ? '1.2' : '2'}
            fill={lit ? litFill : dimFill}
          />
        )),
      )}
    </svg>
  );
};
