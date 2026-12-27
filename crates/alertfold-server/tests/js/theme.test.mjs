import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const script = readFileSync(new URL("../../templates/theme.js", import.meta.url), "utf8");

/** A page as far as the script needs one. */
function open({ dark = false, kept = {}, blocked = false } = {}) {
  const on = {};
  const listen = (kind, run) => { on[kind] = run; };
  const documentElement = { dataset: {} };
  const system = { matches: dark, addEventListener: listen };
  const storage = {
    getItem: (key) => kept[key] ?? null,
    setItem: (key, value) => { kept[key] = value; },
    removeItem: (key) => { delete kept[key]; },
  };
  const context = {
    document: { documentElement, addEventListener: listen },
    matchMedia: () => system,
    addEventListener: listen,
  };
  Object.defineProperty(context, "localStorage", {
    get() {
      if (blocked) throw new Error("not allowed");
      return storage;
    },
  });
  runInNewContext(script, context);
  return {
    kept,
    theme: () => documentElement.dataset.theme,
    press: (found = true) => on.click({ target: { closest: () => found } }),
    systemTurns: (matches) => { system.matches = matches; on.change(); },
    otherTab: () => on.storage(),
  };
}

test("follows the system until another is chosen", () => {
  const page = open({ dark: true });
  assert.equal(page.theme(), "dark");
  page.systemTurns(false);
  assert.equal(page.theme(), "light");
  page.press();
  assert.equal(page.theme(), "dark");
  page.systemTurns(false);
  assert.equal(page.theme(), "dark");
  assert.equal(open({ kept: page.kept }).theme(), "dark");
});

test("choosing the one of the system follows it again", () => {
  const page = open({ kept: { theme: "dark" } });
  page.press();
  assert.equal(page.theme(), "light");
  assert.deepEqual(page.kept, {});
  page.systemTurns(true);
  assert.equal(page.theme(), "dark");
});

test("other clicks and what it does not know change nothing", () => {
  const page = open({ kept: { theme: "purple" } });
  page.press(false);
  assert.equal(page.theme(), "light");
});

test("changes with the other tabs", () => {
  const page = open();
  page.kept.theme = "dark";
  page.otherTab();
  assert.equal(page.theme(), "dark");
});

test("works if the browser keeps nothing", () => {
  const page = open({ blocked: true });
  page.press();
  assert.equal(page.theme(), "dark");
});
