/**
 * Text a document supplied, made safe for a Markdown heading, table cell or
 * list item: it cannot end the cell or the line, open a link, an autolink,
 * emphasis, code, math, HTML or an entity, nor a heading or a list of its
 * own at the start of an item. White space runs become one space; the
 * characters that start inline structure get a backslash, which CommonMark
 * defines for every ASCII punctuation character, so the text renders as
 * written. A colon is escaped only where it can start an autolink (before
 * `//`, after `mailto` and `xmpp`), so the raw text stays readable where it
 * is pasted. Replacements without backtracking, linear.
 *
 * Not for a code span: a backslash is text in there, so a name could end it.
 * Every report writes the text of a document as plain text instead.
 */
export function markdownText(text: string): string {
  return text
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[\\`*_[\]<>|~&!$]/g, '\\$&')
    .replace(/:(?=\/\/)/g, '\\:')
    .replace(/(mailto|xmpp):/gi, '$1\\:')
    .replace(/(www)\./gi, '$1\\.')
    .replace(/^(#{1,6}|[-+])(?= )/, '\\$1')
    .replace(/^(\d{1,9})([.)])(?= )/, '$1\\$2');
}

/**
 * An address as a link: http(s) and nothing in it that would end the link
 * (white space, angle brackets, control characters). Anything else is text.
 */
export function markdownLink(url: string): string {
  return /^https?:\/\/[^\s<>\p{Cc}]+$/iu.test(url) ? `<${url}>` : markdownText(url);
}
