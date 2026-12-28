import { editor } from "./editor.js";

const form = document.getElementById("playground");
if (form) {
  const at = (id) => document.getElementById(id);
  const template = form.elements.template;
  // Until somebody writes, the template follows the destination and the kind.
  let touched = false;
  let asked = 0;
  let timer;
  let last;
  // What somebody wrote over the values of the alert.
  let written = {};

  const writer = editor(at("box"), template, () => {
    touched = true;
    soon();
  });

  const LINES = {
    labels: {
      show: (labels) => Object.entries(labels).map(([name, value]) => `${name} = ${value}`),
      read: (lines) =>
        Object.fromEntries(
          lines.map((line) => {
            const [name, ...value] = line.split("=");
            return [name.trim(), value.join("=").trim()];
          }),
        ),
    },
    links: {
      show: (links) => links.map(({ title, url }) => `${title} ${url}`),
      read: (lines) =>
        lines.map((line) => {
          const [, title, url] = /^(.*?)\s*(\S+)$/.exec(line);
          return { title: title || url, url };
        }),
    },
    about: {
      show: (about) => about.map(({ kind, value }) => `${kind} ${value}`),
      // Without those that are still being written.
      read: (lines) =>
        lines
          .map((line) => /^(server|site|image|repository|address|advisory)\s+(\S.*)$/.exec(line))
          .filter(Boolean)
          .map(([, kind, value]) => ({ kind, value })),
    },
  };
  const fields = [...form.querySelectorAll("[data-value]")];
  const readField = ({ dataset, value }) => {
    const lines = LINES[dataset.value];
    if (lines) return lines.read(value.split("\n").map((line) => line.trim()).filter(Boolean));
    return ["count", "episode"].includes(dataset.value) ? Math.max(1, Math.trunc(Number(value)) || 1) : value;
  };
  const showOriginal = () => {
    at("original").hidden = Object.keys(written).length === 0;
  };
  const showValues = (values) => {
    const all = {
      ...values,
      silenced_by: values.silenced?.by,
      silenced_until: values.silenced?.until,
    };
    for (const field of fields) {
      const name = field.dataset.value;
      if (name in written) continue;
      const value = all[name];
      field.value = LINES[name] ? LINES[name].show(value).join("\n") : (value ?? "");
    }
    for (const output of form.querySelectorAll("[data-made]")) {
      output.textContent = all[output.dataset.made] ?? "empty now";
      output.classList.toggle("none", all[output.dataset.made] === null);
    }
    form.querySelector("[data-value=resolved_at]").disabled = values.status !== "resolved";
    form.querySelector("[data-value=silenced_until]").disabled = !values.silenced;
    if (form.elements.incident.value) {
      form.elements.nature.value = values.nature;
      form.elements.severity.value = values.severity;
    }
    showOriginal();
  };

  const chosen = () => ({
    destination: form.elements.destination.value,
    incident: form.elements.incident.value ? Number(form.elements.incident.value) : null,
    nature: form.elements.nature.value,
    severity: form.elements.severity.value,
    status: form.elements.status.value,
    template: touched ? template.value : null,
    values: written,
  });

  const post = (path) =>
    fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(chosen()),
    });

  const showConfig = () => {
    const key = at("only").checked ? `templates.${last.nature}` : "template";
    at("config").textContent = `${key} = ${last.config}`;
    at("owner").textContent = form.elements.destination.value;
  };

  const tabs = ["visual", "code", "configuration"].map(at);
  let tab = "visual";
  /// Where to write: visual, unless the template cannot be.
  let wanted = true;
  const showTab = () => {
    const visible = writer.visible();
    const visual = wanted && visible && writer.show(true);
    if (!visual) writer.show(false);
    at("box").hidden = !visual;
    template.hidden = visual;
    at("visual").disabled = !visible;
    at("only-code").hidden = visible;
    const keep = tab === "configuration";
    at("write").hidden = keep;
    at("keep").hidden = !keep;
    const open = keep ? tab : visual ? "visual" : "code";
    if (!keep) at("write").setAttribute("aria-labelledby", open);
    for (const { id } of tabs) {
      at(id).setAttribute("aria-selected", id === open);
      at(id).tabIndex = id === open ? 0 : -1;
    }
    showFormats();
  };
  const openTab = (id) => {
    tab = id;
    if (id !== "configuration") wanted = id === "visual";
    showTab();
  };
  const tools = [...form.querySelectorAll(".tools [data-name]")];
  const showFormats = () => {
    const active = writer.active(tools.map((tool) => tool.dataset.name));
    for (const tool of tools) tool.setAttribute("aria-pressed", active.includes(tool.dataset.name));
  };

  const show = (answer) => {
    last = answer;
    const editable = answer.template !== null;
    if (editable && !touched) writer.load(answer.template);
    at("editor").hidden = !editable;
    at("untouchable").hidden = editable;
    at("reset").disabled = !touched;
    for (const button of form.querySelectorAll("[data-insert]")) button.disabled = !editable;
    showTab();
    showValues(answer.values);
    at("problem").textContent = answer.error ?? "";
    at("send").disabled = answer.error !== null;
    if (answer.text !== null) {
      // The server only lets through the tags that Telegram has.
      if (editable) at("message").innerHTML = answer.text;
      else at("message").textContent = answer.text;
    }
    at("message").classList.toggle("old", answer.error !== null);
    if (editable) showConfig();
  };

  const preview = async () => {
    const turn = ++asked;
    try {
      const response = await post("/playground/preview");
      if (!response.ok) throw new Error((await response.text()) || `Error ${response.status}`);
      const answer = await response.json();
      if (turn === asked) show(answer);
    } catch (error) {
      if (turn !== asked) return;
      at("problem").textContent = error.message;
      at("message").classList.add("old");
      at("send").disabled = true;
      showOriginal();
    }
  };

  const soon = () => {
    at("result").textContent = "";
    clearTimeout(timer);
    timer = setTimeout(preview, 150);
  };

  form.addEventListener("input", (event) => {
    if (event.target.id === "only") return showConfig();
    // These have their own.
    if (at("box").contains(event.target) || ["when", "url"].includes(event.target.id)) return;
    if (event.target === template) touched = true;
    if (event.target.dataset.value) written[event.target.dataset.value] = readField(event.target);
    if (["incident", "nature"].includes(event.target.name)) written = {};
    if (event.target.name === "incident") {
      const { status } = event.target.selectedOptions[0].dataset;
      form.elements.status.value = status ?? "open";
      const real = event.target.value !== "";
      form.elements.nature.disabled = real;
      form.elements.severity.disabled = real;
    }
    soon();
  });

  // A button that is pressed would take the selection away.
  form.addEventListener("mousedown", (event) => {
    if (event.target.closest(".tools button, [data-insert]")) event.preventDefault();
  });
  document.addEventListener("selectionchange", showFormats);
  for (const tool of form.querySelectorAll("[data-format]")) {
    tool.addEventListener("click", () => writer.format(tool.dataset.format));
  }
  for (const button of form.querySelectorAll("[data-insert]")) {
    button.addEventListener("click", () => {
      const name = button.dataset.insert;
      // To see where it goes.
      if (tab === "configuration") openTab(wanted ? "visual" : "code");
      if (name === "links") {
        const link = '<a href="{{ link.url }}">{{ link.title }}</a>';
        writer.insert(`{% for link in links %}{% if not loop.first %} · {% endif %}${link}{% endfor %}`);
      } else if (name === "about") {
        writer.insert("{% for thing in about %}{% if not loop.first %}, {% endif %}{{ thing.value }}{% endfor %}");
      } else if (name === "labels") {
        const [first] = Object.keys(last?.values.labels ?? {});
        const plain = /^[a-z_]\w*$/i.test(first ?? "team");
        writer.insert(plain ? `{{ labels.${first ?? "team"} }}` : `{{ labels[${JSON.stringify(first)}] }}`);
      } else {
        writer.insert(`{{ ${name} }}`);
      }
    });
  }
  at("when").addEventListener("change", (event) => {
    if (event.target.value) writer.when(event.target.value);
    event.target.value = "";
  });
  const askAddress = (open) => {
    at("address").hidden = !open;
    at("link").setAttribute("aria-expanded", open);
    if (open) at("url").focus();
  };
  at("link").addEventListener("click", () => {
    if (writer.active(["a"]).length > 0) writer.format("<a>");
    else askAddress(at("address").hidden);
  });
  const addLink = () => {
    const url = at("url").value.trim();
    if (!url) return at("url").focus();
    askAddress(false);
    // A quote would end the address, but not inside {{ }}.
    const parts = url.split(/(\{\{.*?\}\})/).map((part, i) => (i % 2 ? part : part.replace(/["<>]/g, encodeURIComponent)));
    writer.link(parts.join(""));
    at("url").value = "";
  };
  at("add-link").addEventListener("click", addLink);
  at("url").addEventListener("keydown", (event) => {
    if (event.key === "Escape") askAddress(false);
    if (event.key !== "Enter") return;
    event.preventDefault();
    addLink();
  });
  // Enter in a value is not to send a test.
  at("values").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && event.target.matches("input")) event.preventDefault();
  });
  for (const button of tabs) {
    button.addEventListener("click", (event) => {
      openTab(button.id);
      // With the keyboard, the focus stays to go on to the next one.
      if (event.detail > 0 && tab !== "configuration") writer.focus();
    });
    button.addEventListener("keydown", (event) => {
      const usable = tabs.filter((other) => !other.disabled);
      const now = usable.indexOf(button);
      const next = {
        ArrowLeft: usable.at(now - 1),
        ArrowRight: usable[(now + 1) % usable.length],
        Home: usable[0],
        End: usable.at(-1),
      }[event.key];
      if (!next) return;
      event.preventDefault();
      openTab(next.id);
      next.focus();
    });
  }
  at("original").addEventListener("click", () => {
    written = {};
    preview();
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    at("send").disabled = true;
    at("result").textContent = "Sending…";
    try {
      const response = await post("/playground/send");
      at("result").textContent = response.ok
        ? "Sent"
        : `Not sent: ${(await response.text()) || response.status}`;
    } catch (error) {
      at("result").textContent = `Not sent: ${error.message}`;
    }
    at("send").disabled = false;
  });

  at("reset").addEventListener("click", () => {
    touched = false;
    preview();
  });

  at("copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(at("config").textContent);
      at("copy").textContent = "Copied";
    } catch {
      // Without HTTPS there is no clipboard.
      getSelection().selectAllChildren(at("config"));
      at("copy").textContent = "Selected";
    }
    setTimeout(() => (at("copy").textContent = "Copy"), 1500);
  });

  preview();
}
