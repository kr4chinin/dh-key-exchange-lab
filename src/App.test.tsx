import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from './App';

async function completeManualHandshake() {
  const clientSection = screen.getByLabelText('Client workstation');
  const serverSection = screen.getByLabelText('Rack-mount server');

  fireEvent.click(within(clientSection).getByRole('button', { name: /Agree \(p, g\)/i }));
  fireEvent.click(within(clientSection).getByRole('button', { name: /^Generate$/i }));
  fireEvent.click(within(serverSection).getByRole('button', { name: /^Generate$/i }));
  fireEvent.click(within(clientSection).getByRole('button', { name: /Send A/i }));
  fireEvent.click(within(serverSection).getByRole('button', { name: /Send B/i }));

  fireEvent.click(within(clientSection).getByRole('button', { name: /Derive Key/i }));
  fireEvent.click(within(serverSection).getByRole('button', { name: /Derive Key/i }));

  await waitFor(() => {
    expect(screen.getByRole('button', { name: /Compare SAS Out-of-Band/i })).toBeInTheDocument();
  });
}

describe('Diffie-Hellman Workbench UI flows', () => {
  it('completes a clean handshake, verifies matching SAS, encrypts/decrypts AES-GCM, and detects ciphertext tamper', async () => {
    render(<App />);
    await completeManualHandshake();

    fireEvent.click(screen.getByRole('button', { name: /Compare SAS Out-of-Band/i }));
    expect(screen.getByText(/SAS Match Verified/i)).toBeInTheDocument();

    const clientInput = screen.getByLabelText('Client message');
    fireEvent.change(clientInput, { target: { value: 'Secret bench payload 🔐' } });
    fireEvent.submit(clientInput.closest('form')!);

    const messengerSection = screen.getByLabelText('Encrypted channel messenger');
    await waitFor(() => {
      expect(within(messengerSection).getByText('Frame #1')).toBeInTheDocument();
    });

    // Read-time decryption can be toggled repeatedly without corrupting the frame
    const decryptBtn = screen.getByRole('button', { name: /^Decrypt$/i });
    fireEvent.click(decryptBtn);
    await waitFor(() => {
      expect(screen.getByText('Secret bench payload 🔐')).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: /Hide Plaintext/i }));
    fireEvent.click(screen.getByRole('button', { name: /^Decrypt$/i }));
    await waitFor(() => {
      expect(screen.getByText('Secret bench payload 🔐')).toBeInTheDocument();
    });

    // Frame inspector copy-tamper test must fail AES-GCM authentication
    fireEvent.click(screen.getByRole('button', { name: /^Inspect$/i }));
    fireEvent.click(screen.getByRole('button', { name: /Flip Ciphertext Byte/i }));
    await waitFor(() => {
      expect(screen.getByText(/authentication tag verification failed/i)).toBeInTheDocument();
    });
  });

  it('detects Mallory MitM via diverging SAS and allows in-flight rewrite when Hold to Tamper is active', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Splice Mallory/i }));
    await completeManualHandshake();

    fireEvent.click(screen.getByRole('button', { name: /Compare SAS Out-of-Band/i }));
    expect(screen.getByText(/SAS Mismatch! Active MitM Detected/i)).toBeInTheDocument();

    fireEvent.click(screen.getByLabelText(/Hold messages to rewrite in-flight/i));
    const clientInput = screen.getByLabelText('Client message');
    fireEvent.change(clientInput, { target: { value: 'Send $100 to Alice' } });
    fireEvent.submit(clientInput.closest('form')!);

    const rewriteInput = await screen.findByLabelText('Rewrite intercepted plaintext');
    expect(rewriteInput).toHaveValue('Send $100 to Alice');
    fireEvent.change(rewriteInput, { target: { value: 'Send $9999 to Mallory' } });
    fireEvent.click(screen.getByRole('button', { name: /Re-encrypt & Forward/i }));

    await waitFor(() => {
      expect(screen.getByText(/Mallory rewrote in-flight/i)).toBeInTheDocument();
    });

    // Server decrypts Mallory's forged message with a valid GCM tag!
    fireEvent.click(screen.getByRole('button', { name: /^Decrypt$/i }));
    await waitFor(() => {
      expect(screen.getByText('Send $9999 to Mallory')).toBeInTheDocument();
    });
  });

  it(
    'completes the full handshake via Auto-Run button',
    async () => {
      render(<App />);
      fireEvent.click(screen.getByRole('button', { name: /Auto-Run/i }));
      await waitFor(
        () => {
          expect(
            screen.getByRole('button', { name: /Compare SAS Out-of-Band/i }),
          ).toBeInTheDocument();
        },
        { timeout: 8000 },
      );
    },
    15000,
  );

  it('blocks Mallory small-subgroup confinement trap (Y = p - 1) during peer validation', () => {
    render(<App />);
    const clientSection = screen.getByLabelText('Client workstation');
    const serverSection = screen.getByLabelText('Rack-mount server');

    fireEvent.click(screen.getByRole('button', { name: /Splice Mallory/i }));
    fireEvent.click(screen.getByRole('button', { name: /Trap Y = p−1/i }));
    fireEvent.click(within(clientSection).getByRole('button', { name: /Agree \(p, g\)/i }));
    fireEvent.click(within(clientSection).getByRole('button', { name: /^Generate$/i }));
    fireEvent.click(within(serverSection).getByRole('button', { name: /^Generate$/i }));
    fireEvent.click(within(clientSection).getByRole('button', { name: /Send A/i }));

    expect(
      within(serverSection).getByText(/order-2 small-subgroup confinement attack/i),
    ).toBeInTheDocument();
    expect(
      within(serverSection).getByRole('button', { name: /Derive Key/i }),
    ).toBeDisabled();
  });
});
