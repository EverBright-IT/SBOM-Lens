/**
 * The text of a VS Code notification that carries anything from outside: a
 * path out of a link, a registry's answer, an error of either. VS Code
 * renders `[label](target)` in a notification as a link, `command:` targets
 * included, so a foreign text could put a clickable command into a message
 * of the extension. Brackets are replaced, control characters become spaces,
 * and the text is cut to what a notification shows.
 */
const MESSAGE_MAX = 500;

export function plainMessage(text: string): string {
  // eslint-disable-next-line no-control-regex -- control characters are the point
  const controls = /[\u0000-\u001f\u007f]+/g;
  return text.replace(/\[/g, '(').replace(/\]/g, ')').replace(controls, ' ').slice(0, MESSAGE_MAX);
}
