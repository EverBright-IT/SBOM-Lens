/**
 * The name a save dialog suggests, from a name the webview sent. Such a name
 * can come from a delivery or a registry (a resource name, a version), so it
 * is reduced to a plain file name: the last path segment, no leading dots,
 * and only characters that are safe in a file name everywhere. Joined to the
 * workspace folder it then stays in that folder; a name with `..` or
 * `.vscode/` in it no longer points the dialog anywhere else.
 */
const FILE_NAME_MAX = 200;

export function saveDialogName(name: string, fallback: string): string {
  const base = name.split(/[\\/]/).pop() ?? '';
  const safe = base
    .replace(/[^A-Za-z0-9._-]/g, '-')
    .replace(/^[.-]+/, '')
    .slice(0, FILE_NAME_MAX);
  return safe === '' ? fallback : safe;
}
