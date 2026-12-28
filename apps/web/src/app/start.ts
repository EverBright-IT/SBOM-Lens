import { host } from '../host/adapter';
import { ingestPush } from './ingest';
import { initProfiles } from './profiles';

/**
 * Starts the app on the stored preferences and takes the files the host
 * pushes. In VS Code the page can come from an older HTML, so it waits for
 * the preferences the extension sends ahead of any file: a profile of the
 * workspace is among those files, and whether its policy applies depends on
 * the one the reader has chosen.
 */
export function startApp(render: () => void): void {
  const start = () => {
    initProfiles();
    render();
  };
  const page = host();
  if (page.onPrefsCurrent) page.onPrefsCurrent(start);
  else start();
  page.onIngestMessage((files, opts) => void ingestPush(files, opts));
}
