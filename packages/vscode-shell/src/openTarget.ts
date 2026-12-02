/**
 * What "Open with ..." acts on. The explorer passes its selection (every
 * selected resource as the second argument). The command palette passes
 * nothing: the command then takes the file of the active text editor, or of
 * the active tab when that is not a text editor, so a file opens whatever it
 * is called. Generic over the resource type to stay free of the vscode API.
 */
export function pickOpenTargets<T>(
  uri: T | undefined,
  uris: readonly T[] | undefined,
  active: { textEditor?: T; tab?: T },
): T[] {
  if (uris !== undefined && uris.length > 0) return [...uris];
  const single = uri ?? active.textEditor ?? active.tab;
  return single !== undefined ? [single] : [];
}

/**
 * How a file named by a link from outside is opened. Small regular files are
 * read and pushed as bytes. A larger one goes to the custom editor, which
 * serves it to the webview from disk: reading it would put the whole file
 * into the extension host's memory. Anything that is no regular file (a
 * directory, a device that never ends) is not opened at all.
 */
export function localPathRoute(
  stat: { isFile: boolean; size: number },
  inlineMaxBytes: number,
): 'push' | 'editor' | 'refuse' {
  if (!stat.isFile || !Number.isFinite(stat.size) || stat.size < 0) return 'refuse';
  return stat.size <= inlineMaxBytes ? 'push' : 'editor';
}
