import { beforeEach, describe, expect, it, vi } from 'vitest';
import { openBlob } from './ingest';
import { useAppStore } from './store';

/**
 * Two deliveries opened in quick succession: the one opened last is the one
 * shown, whichever answer arrives last. The worker here holds its answers
 * until the test releases them, in the order the test picks.
 */

const { held, fakeWorker } = vi.hoisted(() => {
  const held = new Map<string, () => void>();
  const fakeWorker = {
    onmessage: null as ((event: MessageEvent) => void) | null,
    postMessage(message: { kind: string; id: number; fileName?: string }) {
      if (message.kind !== 'bundle') return;
      held.set(message.fileName!, () =>
        fakeWorker.onmessage?.({
          data: {
            kind: 'bundle',
            id: message.id,
            bundle: { fileName: message.fileName, roots: [], componentVersions: [] },
            extracted: [],
            diagnostics: [],
          },
        } as MessageEvent),
      );
    },
    terminate() {},
  };
  return { held, fakeWorker };
});

vi.mock('../host', () => ({ host: { createWorker: () => fakeWorker } }));

const shown = () => useAppStore.getState().delivery?.bundle.fileName;
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(() => {
  held.clear();
  useAppStore.setState({ delivery: null, loading: null, loadError: null });
});

describe('a delivery opened while another is still loading', () => {
  it('shows the one opened last, though the first answers last', async () => {
    const first = openBlob('first.ctf', new Blob(['a']));
    const second = openBlob('second.ctf', new Blob(['b']));
    expect(useAppStore.getState().loading).toBe('second.ctf');

    held.get('second.ctf')!();
    await second;
    expect(shown()).toBe('second.ctf');

    // The answer for the delivery opened first comes in late: it is dropped.
    held.get('first.ctf')!();
    await first;
    await settle();
    expect(shown()).toBe('second.ctf');
    expect(useAppStore.getState().loadError).toBeNull();
  });

  it('keeps loading until the one opened last answers', async () => {
    const first = openBlob('first.ctf', new Blob(['a']));
    const second = openBlob('second.ctf', new Blob(['b']));

    held.get('first.ctf')!();
    await first;
    await settle();
    expect(shown()).toBeUndefined();
    expect(useAppStore.getState().loading).toBe('second.ctf');

    held.get('second.ctf')!();
    await second;
    expect(shown()).toBe('second.ctf');
    expect(useAppStore.getState().loading).toBeNull();
  });
});
