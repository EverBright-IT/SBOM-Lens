import { describe, expect, it } from 'vitest';
import { plainMessage } from './message';

describe('plainMessage', () => {
  it('leaves no markdown link in a text from outside', () => {
    const text = plainMessage('could not open [run](command:workbench.action.terminal.new) (Error: [x](https://e.example))');
    expect(text).not.toMatch(/[[\]]/);
    expect(text).toContain('(run)(command:workbench.action.terminal.new)');
  });

  it('keeps an ordinary message as it is', () => {
    const message = 'OCM Lens: ghcr.io: HTTP 404 for acme/component-descriptors/acme.org/app tags';
    expect(plainMessage(message)).toBe(message);
  });

  it('flattens control characters and cuts a long text', () => {
    expect(plainMessage('a\n\u0000b\tc')).toBe('a b c');
    expect(plainMessage('x'.repeat(10_000))).toHaveLength(500);
  });
});
