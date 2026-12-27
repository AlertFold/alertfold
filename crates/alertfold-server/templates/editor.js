// A box to write a template seeing how it looks. The template is always the text:
// each change is made there and the box is drawn again from it, so the browser
// never decides what the template says.

import { encode, has, kind, read, replace, tidy, toggle, when } from "./markup.js";

const SHOWN = { b: "b", i: "i", u: "u", s: "s", code: "code", pre: "pre", blockquote: "blockquote" };
const OWN = "application/x-alertfold-template";
const ENTITIES = { "&lt;": "<", "&gt;": ">", "&quot;": '"', "&amp;": "&" };
const WORDS = 600;

function title(piece) {
  const inner = piece.raw.replace(/^\{[{%#][-+]?\s*|\s*[-+]?[}%#]\}$/g, "");
  if (piece.type === "note") return "note";
  if (piece.type === "block" && piece.closes) return `end ${piece.name.slice(3)}`;
  return inner;
}

function chip(piece) {
  const element = document.createElement("span");
  element.contentEditable = "false";
  element.className = `chip ${piece.type}`;
  element.dataset.raw = piece.raw;
  element.title = piece.raw;
  element.textContent = piece.type === "entity" ? (ENTITIES[piece.raw] ?? piece.raw) : title(piece);
  return element;
}

function wrapper(piece) {
  const element = document.createElement(SHOWN[kind(piece.name)] ?? "span");
  // Never the address itself: what a template says must not be followed here.
  if (piece.name === "a") element.title = piece.raw;
  element.classList.add(`tag-${kind(piece.name)}`);
  element.dataset.open = piece.raw;
  element.dataset.close = piece.partner.raw;
  return element;
}

function draw(root, pieces) {
  const top = document.createDocumentFragment();
  let into = top;
  for (const piece of pieces) {
    if (piece.type === "text") into.append(piece.raw);
    else if (piece.type !== "tag") into.append(chip(piece));
    else if (piece.closes) into = into.parentNode;
    else {
      const element = wrapper(piece);
      into.append(element);
      into = element;
    }
  }
  // Without it, the last line cannot be reached if it is empty.
  const end = document.createElement("br");
  end.dataset.end = "";
  top.append(end);
  root.replaceChildren(top);
}

/// The template that the box shows, and where in it are some points of the box.
function gather(root, points = []) {
  let source = "";
  const found = points.map(() => null);
  const visit = (node) => {
    points.forEach((point, index) => {
      if (point.node === node && node.nodeType === Node.TEXT_NODE) {
        found[index] = source.length + encode(node.data.slice(0, point.offset)).length;
      }
    });
    if (node.nodeType === Node.TEXT_NODE) {
      source += encode(node.data);
    } else if (node.dataset.raw !== undefined) {
      points.forEach((point, index) => {
        if (node.contains(point.node)) found[index] = source.length + node.dataset.raw.length;
      });
      source += node.dataset.raw;
    } else if (node.nodeName === "BR") {
      if (node.dataset.end === undefined) source += "\n";
    } else {
      source += node.dataset.open ?? "";
      const here = (at) =>
        points.forEach((point, index) => {
          if (point.node === node && point.offset === at) found[index] = source.length;
        });
      node.childNodes.forEach((child, at) => {
        here(at);
        visit(child);
      });
      here(node.childNodes.length);
      source += node.dataset.close ?? "";
    }
  };
  visit(root);
  return { source, found: found.map((at) => at ?? source.length) };
}

/// Where in the box is a place of the template.
function locate(root, wanted) {
  let at = 0;
  const visit = (node) => {
    for (const [index, child] of [...node.childNodes].entries()) {
      if (child.nodeType === Node.TEXT_NODE) {
        if (wanted <= at + child.data.length) return [child, Math.max(0, wanted - at)];
        at += child.data.length;
        continue;
      }
      if (wanted <= at) return [node, index];
      if (child.dataset.raw !== undefined) {
        at += child.dataset.raw.length;
      } else if (child.dataset.open !== undefined) {
        at += child.dataset.open.length;
        const inside = visit(child);
        if (inside) return inside;
        if (wanted < at + child.dataset.close.length) return [child, child.childNodes.length];
        at += child.dataset.close.length;
      }
    }
    return null;
  };
  // Before the last <br>, which is not of the template.
  return visit(root) ?? [root, Math.max(0, root.childNodes.length - 1)];
}

/// `area` always has the template. `changed` is called when it is changed here.
export function editor(box, area, changed) {
  let state = { source: "", start: 0, end: 0 };
  let visual = true;
  let past = [];
  let future = [];
  let writing = 0;

  const parses = (source) => {
    try {
      return read(source);
    } catch {
      return null;
    }
  };

  const selected = () => {
    if (!visual) return { start: area.selectionStart, end: area.selectionEnd };
    const selection = getSelection();
    if (selection.rangeCount === 0 || !box.contains(selection.anchorNode)) return state;
    const range = selection.getRangeAt(0);
    const { found } = gather(box, [
      { node: range.startContainer, offset: range.startOffset },
      { node: range.endContainer, offset: range.endOffset },
    ]);
    return { start: found[0], end: Math.max(...found) };
  };

  const select = () => {
    if (!visual) return area.setSelectionRange(state.start, state.end);
    const [from, fromAt] = locate(box, state.start);
    const [to, toAt] = state.end === state.start ? [from, fromAt] : locate(box, state.end);
    getSelection().setBaseAndExtent(from, fromAt, to, toAt);
  };

  const put = (next) => {
    const pieces = parses(next.source);
    if (visual && !pieces) return false;
    state = next;
    area.value = next.source;
    if (visual) draw(box, pieces);
    return true;
  };

  /// `together`: undone in one go with the one before, if it was just now.
  const change = (next, together = false) => {
    const before = { ...state, ...selected() };
    if (!put(next)) return;
    const now = Date.now();
    if (!together || now - writing > WORDS) past.push(before);
    writing = together ? now : 0;
    future = [];
    (visual ? box : area).focus();
    select();
    changed();
  };

  const attempt = (edit, together) => {
    const { start, end } = selected();
    let next;
    try {
      next = edit(visual ? state.source : area.value, start, end);
    } catch {
      return; // Half written. The message says what is wrong.
    }
    change(next, together);
  };

  const step = (from, to) => {
    const next = from.pop();
    if (!next) return;
    to.push({ ...state, ...selected() });
    writing = 0;
    put(next);
    select();
    changed();
  };

  const write = (text, together) =>
    attempt((source, start, end) => replace(source, start, end, text), together);

  /// What to delete if there is no selection and next to the caret there is
  /// something that is not text: the browser would not know.
  const neighbour = (at, back) =>
    parses(state.source)?.find(
      (piece) =>
        piece.type !== "text" && piece.type !== "tag" && (back ? piece.end : piece.start) === at,
    );

  box.addEventListener("beforeinput", (event) => {
    if (event.isComposing) return;
    const { inputType: type } = event;
    const { start, end } = selected();
    if (type === "insertText") {
      event.preventDefault();
      write(encode(event.data ?? ""), true);
    } else if (type === "insertParagraph" || type === "insertLineBreak") {
      event.preventDefault();
      write("\n");
    } else if (type.startsWith("format") || type === "insertFromDrop" || type === "deleteByDrag") {
      event.preventDefault();
    } else if (type === "historyUndo" || type === "historyRedo") {
      event.preventDefault();
      type === "historyUndo" ? step(past, future) : step(future, past);
    } else if (type.startsWith("delete")) {
      const next = start === end && neighbour(start, !type.endsWith("Forward"));
      if (start === end && !next) return;
      event.preventDefault();
      const [from, to] = next ? [next.start, next.end] : [start, end];
      attempt((source) => tidy(replace(source, from, to, "")));
    }
  });

  // What the browser did itself: whole words, corrections, and other keyboards.
  const taken = () => {
    const selection = getSelection();
    const point = { node: selection.focusNode, offset: selection.focusOffset };
    const { source, found } = gather(box, [point]);
    // A browser leaves a <br> in an empty box.
    const next = { source: source === "\n" ? "" : source, start: found[0], end: found[0] };
    if (next.source === state.source) return;
    if (!parses(next.source)) return void (put(state) && select());
    change(tidy(next), true);
  };
  box.addEventListener("input", (event) => {
    if (!event.isComposing) taken();
  });
  box.addEventListener("compositionend", taken);

  box.addEventListener("paste", (event) => {
    event.preventDefault();
    const own = event.clipboardData.getData(OWN);
    const text = event.clipboardData.getData("text/plain").replace(/\r\n?/g, "\n");
    write(own && parses(own) ? own : encode(text));
  });
  for (const type of ["copy", "cut"]) {
    box.addEventListener(type, (event) => {
      const { start, end } = selected();
      if (start === end) return;
      event.preventDefault();
      const part = state.source.slice(start, end);
      event.clipboardData.setData("text/plain", part);
      event.clipboardData.setData(OWN, part);
      if (type === "cut") attempt((source) => tidy(replace(source, start, end, "")));
    });
  }

  const format = (open) => attempt((source, start, end) => toggle(source, start, end, open));

  box.addEventListener("keydown", (event) => {
    if (!(event.metaKey || event.ctrlKey) || event.altKey) return;
    const key = event.key.toLowerCase();
    const action = {
      b: () => format("<b>"),
      i: () => format("<i>"),
      u: () => format("<u>"),
      z: () => (event.shiftKey ? step(future, past) : step(past, future)),
      y: () => step(future, past),
    }[key];
    if (!action) return;
    event.preventDefault();
    action();
  });

  // The buttons and the fields take the focus away, but not the place.
  document.addEventListener("selectionchange", () => {
    if (visual && box.contains(getSelection().anchorNode)) state = { ...state, ...selected() };
  });

  return {
    format,
    insert: (text) => write(text),
    /// Without a selection, the address is also what is read.
    link: (url) => {
      const { start, end } = selected();
      const open = `<a href="${url}">`;
      if (start === end) write(`${open}${url}</a>`);
      else format(open);
    },
    focus: () => {
      (visual ? box : area).focus();
      if (visual) select();
    },
    when: (condition) => attempt((source, start, end) => when(source, start, end, condition)),
    /// The formats of what is selected, for the buttons.
    active: (names) => {
      const { start, end } = selected();
      const source = visual ? state.source : area.value;
      return parses(source) ? names.filter((name) => has(source, start, end, name)) : [];
    },
    /// Whether the template can be seen, and not only written.
    visible: () => parses(area.value) !== null,
    /// Another template, with nothing to undo.
    load: (source) => {
      if (source === area.value && source === state.source) return;
      past = [];
      future = [];
      if (!put({ source, start: source.length, end: source.length })) area.value = source;
    },
    show: (wanted) => {
      if (wanted === visual) return true;
      const pieces = parses(area.value);
      if (wanted && !pieces) return false;
      visual = wanted;
      if (visual) {
        // What was written as code is not undone here.
        if (area.value !== state.source) [past, future] = [[], []];
        put({ source: area.value, start: area.value.length, end: area.value.length });
      }
      return true;
    },
  };
}
