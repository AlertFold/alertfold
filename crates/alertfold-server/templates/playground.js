"use strict";

const form = document.getElementById("playground");
if (form) {
  const at = (id) => document.getElementById(id);
  const template = form.elements.template;
  // Until somebody writes, the template follows the destination and the kind.
  let touched = false;
  let asked = 0;
  let timer;
  let last;

  const chosen = () => ({
    destination: form.elements.destination.value,
    incident: form.elements.incident.value ? Number(form.elements.incident.value) : null,
    nature: form.elements.nature.value,
    severity: form.elements.severity.value,
    status: form.elements.status.value,
    template: touched ? template.value : null,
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

  const show = (answer) => {
    last = answer;
    const editable = answer.template !== null;
    if (editable && !touched) template.value = answer.template;
    template.hidden = !editable;
    at("untouchable").hidden = editable;
    at("reset").hidden = !editable;
    at("keep").hidden = !editable;
    document.querySelector(".variables").hidden = !editable;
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
      if (turn === asked) at("problem").textContent = error.message;
    }
  };

  form.addEventListener("input", (event) => {
    if (event.target.id === "only") return showConfig();
    if (event.target === template) touched = true;
    if (event.target.name === "incident") {
      const { status } = event.target.selectedOptions[0].dataset;
      form.elements.status.value = status ?? "open";
      const real = event.target.value !== "";
      form.elements.nature.disabled = real;
      form.elements.severity.disabled = real;
    }
    at("result").textContent = "";
    clearTimeout(timer);
    timer = setTimeout(preview, 150);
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
