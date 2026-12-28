import { isAlias, isScalar, parseDocument, visit } from 'yaml';

/**
 * YAML from a file somebody sent. The library's own `parse` compares every
 * key of a map with all keys before it, and looks an alias up by walking the
 * whole document; a small file built for that keeps the one parse worker
 * busy for minutes, and every file after it waits. Both checks are made here
 * in one pass over the parsed nodes: a repeated key is still an error, never
 * a value that silently replaces another.
 */

/** Aliases (`*name`) read per document. Writers use them for the odd shared list; SBOMs hardly at all. */
export const MAX_YAML_ALIASES = 1000;

export function parseYaml(text: string): unknown {
  // Pretty errors index every line up front; the line is worked out below, for the one that is shown.
  const doc = parseDocument(text, { uniqueKeys: false, prettyErrors: false, logLevel: 'error' });
  const error = doc.errors[0];
  if (error) throw new Error(`${error.message} (line ${lineAt(text, error.pos[0])})`);

  let aliases = 0;
  visit(doc, {
    Alias() {
      if (++aliases > MAX_YAML_ALIASES) throw new Error(`more than ${MAX_YAML_ALIASES} YAML aliases`);
    },
    Map(_, map) {
      const seen = new Set<unknown>();
      for (const { key } of map.items) {
        if (isAlias(key) || !isScalar(key)) continue;
        if (seen.has(key.value)) throw new Error(`Map keys must be unique: "${String(key.value).slice(0, 80)}" (line ${lineAt(text, key.range?.[0] ?? 0)})`);
        seen.add(key.value);
      }
    },
  });
  return doc.toJS({ maxAliasCount: 100 }) as unknown;
}

function lineAt(text: string, position: number): number {
  let line = 1;
  for (let i = text.indexOf('\n'); i !== -1 && i < position; i = text.indexOf('\n', i + 1)) line++;
  return line;
}
