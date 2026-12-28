/**
 * Text from a document in a row of a list. CSS cuts it to the width of its
 * column, but the browser still shapes and measures every character it is
 * given, once per row, and a document's name stands in every row. So the
 * text is cut before it reaches the page: a line shows a few dozen
 * characters, a tooltip a few hundred.
 */
export const LINE_TEXT_MAX = 300;
export const TITLE_TEXT_MAX = 1000;

export function clip(text: string, max: number = LINE_TEXT_MAX): string {
  return text.length > max ? `${text.slice(0, max)}...` : text;
}

/** For a `title`: the whole text up to a length a tooltip can show. */
export function clipTitle(text: string): string {
  return clip(text, TITLE_TEXT_MAX);
}

/** How many entries of a list in the detail pane are drawn. A document can list hundreds of thousands. */
export const DETAIL_LIST_CAP = 500;

/** "and 1,234 more", or undefined when everything is shown. */
export function moreThan(cap: number, total: number): string | undefined {
  return total > cap ? `and ${(total - cap).toLocaleString('en-US')} more` : undefined;
}
