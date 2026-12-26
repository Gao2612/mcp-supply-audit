/** Makes hidden characters visible, so text from a hostile package cannot repaint the terminal or the report. */
export function printable(text: string): string {
  return text.replace(/[\u0000-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u2028-\u202E\u2060-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0]|\uDB40[\uDC00-\uDDFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g, (c) => `\\u{${(c.codePointAt(0) as number).toString(16)}}`);
}
