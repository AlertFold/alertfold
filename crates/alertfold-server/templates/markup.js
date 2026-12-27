// What the editor knows about a template: its pieces, and how to change them
// without breaking the rest. Only text goes in and out, never the page, so
// `node --test` can try it.

const VALUE = String.raw`\{\{(?:"[^"]*"|'[^']*'|(?!\{\{|\{%|\}\})[^"'])*\}\}`;
const BLOCK = String.raw`\{%(?:"[^"]*"|'[^']*'|(?!\{\{|\{%|%\})[^"'])*%\}`;
const NOTE = String.raw`\{#[^]*?#\}`;
const TAG = String.raw`<\/?[a-z][a-z-]*(?:${VALUE}|${BLOCK}|"(?:${VALUE}|${BLOCK}|[^"])*"|[^<>"])*>`;
const ENTITY = String.raw`&(?:lt|gt|quot|amp|#\d+|#x[\da-fA-F]+);`;
const PIECES = new RegExp(
  `(?<value>${VALUE})|(?<block>${BLOCK})|(?<note>${NOTE})|(?<tag>${TAG})|(?<entity>${ENTITY})`,
  "g",
);
const JINJA = new RegExp(`(${VALUE}|${BLOCK}|${NOTE})`);
const MIDDLE = new Set(["else", "elif"]);
const SAME = { strong: "b", em: "i", ins: "u", strike: "s", del: "s", "tg-spoiler": "span" };

export const kind = (name) => SAME[name] ?? name;

/// The pieces of a template, in order. Fails if its tags do not make a tree: such
/// a template can be right, but only be written as code.
export function read(source) {
  const pieces = [];
  let done = 0;
  const text = (end) => {
    if (end === done) return;
    const raw = source.slice(done, end);
    if (raw.includes("<")) throw new Error("there is a < that is not of a tag");
    pieces.push({ type: "text", start: done, end, raw });
  };
  for (const match of source.matchAll(PIECES)) {
    text(match.index);
    const raw = match[0];
    done = match.index + raw.length;
    const type = Object.keys(match.groups).find((name) => match.groups[name] !== undefined);
    const piece = { type, start: match.index, end: done, raw };
    if (type === "tag") {
      piece.name = /^<\/?([a-z-]+)/.exec(raw)[1];
      piece.closes = raw.startsWith("</");
    } else if (type === "block") {
      piece.name = /^\{%[-+]?\s*(\w*)/.exec(raw)[1];
      if (piece.name === "raw") throw new Error("it has a raw block");
      piece.closes = piece.name.startsWith("end");
    }
    pieces.push(piece);
  }
  text(source.length);
  pair(pieces);
  return pieces;
}

/// Tells each piece which one closes or opens it. Wrong blocks are left without
/// a partner: the server says what is wrong with them.
function pair(pieces) {
  const tags = [];
  const blocks = [];
  for (const piece of pieces) {
    if (piece.type === "tag") {
      if (!piece.closes) {
        tags.push(piece);
        continue;
      }
      const opener = tags.pop();
      if (opener?.name !== piece.name) throw new Error(`</${piece.name}> closes nothing`);
      opener.partner = piece;
      piece.partner = opener;
    } else if (piece.type === "block") {
      const last = blocks.at(-1);
      if (MIDDLE.has(piece.name)) {
        last?.middles.push(piece);
      } else if (!piece.closes) {
        if (piece.name === "set" && piece.raw.includes("=")) continue;
        if (["include", "import", "from", "extends", "do"].includes(piece.name)) continue;
        piece.middles = [];
        blocks.push(piece);
      } else if (last && piece.name === `end${last.name}`) {
        blocks.pop();
        last.partner = piece;
        piece.partner = last;
      }
    }
  }
  if (tags.length > 0) throw new Error(`<${tags.at(-1).name}> is not closed`);
}

/// Text as somebody writes it. What is Jinja stays so.
export function encode(text) {
  return text
    .split(JINJA)
    .map((part, index) =>
      index % 2 ? part : part.replace(/&(?=(?:lt|gt|quot|amp|#\w+);)/g, "&amp;").replace(/</g, "&lt;"),
    )
    .join("");
}

const inside = (piece, start, end) => piece.start >= start && piece.end <= end;

/// Applies changes to the original text, and says where the selection ends up.
function apply(source, edits, start, end) {
  const sorted = edits
    .map((edit, order) => ({ order, insert: "", until: edit.at, ...edit }))
    .sort((a, b) => a.at - b.at || a.until - b.until || a.order - b.order);
  let out = "";
  let done = 0;
  const moved = { start: null, end: null };
  const copy = (until) => {
    // The start goes after what is added there, and the end before.
    if (moved.end === null && end <= until) moved.end = out.length + Math.max(0, end - done);
    if (moved.start === null && start < until) moved.start = out.length + Math.max(0, start - done);
    if (until > done) {
      out += source.slice(done, until);
      done = until;
    }
  };
  for (const edit of sorted) {
    copy(edit.at);
    out += edit.insert;
    done = Math.max(done, edit.until);
  }
  copy(source.length);
  moved.start ??= out.length;
  moved.end ??= out.length;
  if (moved.end < moved.start) moved.end = moved.start;
  return { source: out, ...moved };
}

/// Where to put a tag so that it covers the selection. It never goes around a
/// block: the spaces that the block removes would stay, and what is not shown
/// would leave an empty tag.
function around(pieces, start, end, open, close) {
  const chosen = pieces.filter((piece) => piece.end > start && piece.start < end);
  const cuts = chosen.filter(
    (piece) =>
      piece.type === "block" ||
      (piece.type === "tag" &&
        (!inside(piece.partner, start, end) ||
          chosen.some(
            (other) =>
              other.type === "block" &&
              other.start > Math.min(piece.start, piece.partner.start) &&
              other.end < Math.max(piece.end, piece.partner.end),
          ))),
  );
  const edits = [];
  const wrap = (from, to) => {
    const parts = pieces.filter((piece) => piece.end > from && piece.start < to);
    // Without the spaces of the ends.
    for (const part of parts) {
      if (part.type !== "text") break;
      const cut = Math.max(from, part.start);
      const text = part.raw.slice(cut - part.start, to - part.start);
      from = cut + text.length - text.trimStart().length;
      if (text.trim()) break;
    }
    for (const part of parts.reverse()) {
      if (part.type !== "text" || to <= from) break;
      const cut = Math.max(from, part.start);
      const text = part.raw.slice(cut - part.start, to - part.start);
      to = cut + text.trimEnd().length;
      if (text.trim()) break;
    }
    if (to > from) edits.push({ at: from, insert: open }, { at: to, insert: close });
  };
  let from = start;
  for (const cut of cuts) {
    if (cut.start > from) wrap(from, cut.start);
    from = Math.max(from, cut.end);
  }
  if (end > from) wrap(from, end);
  return edits;
}

const pairs = (pieces, name) =>
  pieces.filter((piece) => piece.type === "tag" && !piece.closes && kind(piece.name) === name);

/// Whether all of the selection has this format.
export function has(source, start, end, name) {
  const pieces = read(source);
  const found = pairs(pieces, name);
  const covered = (from, to) =>
    found.some((open) => open.end <= from && open.partner.start >= to);
  if (start === end) return covered(start, end);
  const shown = pieces.filter(
    (piece) =>
      piece.end > start &&
      piece.start < end &&
      (piece.type === "value" ||
        piece.type === "entity" ||
        (piece.type === "text" &&
          piece.raw.slice(Math.max(0, start - piece.start), end - piece.start).trim() !== "")),
  );
  return (
    shown.length > 0 &&
    shown.every((piece) => covered(Math.max(start, piece.start), Math.min(end, piece.end)))
  );
}

/// Gives a format to the selection, or takes it away if all of it has it.
export function toggle(source, start, end, open) {
  const tag = /^<([a-z-]+)/.exec(open)[1];
  const close = `</${tag}>`;
  const pieces = read(source);
  const name = kind(tag);
  if (!has(source, start, end, name)) {
    if (start === end) {
      const at = start + open.length;
      return { source: source.slice(0, start) + open + close + source.slice(end), start: at, end: at };
    }
    return apply(source, around(pieces, start, end, open, close), start, end);
  }
  const edits = [];
  for (const opener of pairs(pieces, name)) {
    const closer = opener.partner;
    if (closer.start < start || opener.end > end) continue;
    edits.push({ at: opener.start, until: opener.end }, { at: closer.start, until: closer.end });
    // Only what is selected loses it, unless nothing is.
    if (start === end) continue;
    if (opener.end < start) edits.push(...around(pieces, opener.end, start, opener.raw, closer.raw));
    if (end < closer.start) edits.push(...around(pieces, end, closer.start, opener.raw, closer.raw));
  }
  return apply(source, edits, start, end);
}

/// Writes something in place of the selection. What the selection only has half
/// of stays, except for blocks: without their other half they are an error, so
/// both go and what is between them stays.
export function replace(source, start, end, insert) {
  const edits = [];
  if (end > start) {
    const gone = new Set();
    for (const piece of read(source)) {
      if (piece.end <= start || piece.start >= end) continue;
      if (piece.type === "text") {
        edits.push({ at: Math.max(start, piece.start), until: Math.min(end, piece.end) });
      } else if (piece.type === "tag") {
        if (inside(piece.partner, start, end)) gone.add(piece);
      } else {
        gone.add(piece);
        if (piece.type !== "block" || !piece.partner) continue;
        const opener = piece.closes ? piece.partner : piece;
        for (const part of [opener, opener.partner, ...opener.middles]) gone.add(part);
      }
    }
    for (const piece of gone) edits.push({ at: piece.start, until: piece.end });
  }
  const { source: rest, start: at } = apply(source, edits, start, end);
  const after = at + insert.length;
  return { source: rest.slice(0, at) + insert + rest.slice(at), start: after, end: after };
}

/// Takes away the tags that were left with nothing in them.
export function tidy({ source, start, end }) {
  for (;;) {
    const pieces = read(source);
    const empty = pieces.find((piece) => piece.type === "tag" && piece.partner?.start === piece.end);
    if (!empty) return { source, start, end };
    const edit = { at: empty.start, until: empty.partner.end };
    ({ source, start, end } = apply(source, [edit], start, end));
  }
}

/// Shows the selection, or its line if there is none, only if the alert has
/// something.
export function when(source, start, end, condition) {
  const pieces = read(source);
  if (start === end) {
    start = source.lastIndexOf("\n", start - 1) + 1;
    const next = source.indexOf("\n", end);
    end = next < 0 ? source.length : next;
  }
  // Whole pieces, with their partners.
  for (let changed = true; changed; ) {
    changed = false;
    for (const piece of pieces) {
      if (piece.type === "text" || piece.end <= start || piece.start >= end) continue;
      const opener = piece.closes ? piece.partner : piece;
      for (const part of [piece, piece.partner, opener?.partner]) {
        if (part && !inside(part, start, end)) {
          start = Math.min(start, part.start);
          end = Math.max(end, part.end);
          changed = true;
        }
      }
    }
  }
  // As the standard one does: a line that is not shown leaves no gap.
  const lines = source[start - 1] === "\n" && (end === source.length || source[end] === "\n");
  const [open, close] = lines
    ? [`{%- if ${condition} %}\n`, "\n{%- endif %}"]
    : [`{% if ${condition} %}`, "{% endif %}"];
  return apply(source, [{ at: start, insert: open }, { at: end, insert: close }], start, end);
}
