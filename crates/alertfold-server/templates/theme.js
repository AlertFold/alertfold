// Light or dark, in all the pages. Not a module, to run before anything is drawn.
// It is the one of the system until somebody chooses the other one with a button that
// has `data-switch-theme`. Choosing the one of the system follows it again.
{
  const KEY = "theme";
  const page = document.documentElement;
  const system = matchMedia("(prefers-color-scheme: dark)");
  const ofSystem = () => (system.matches ? "dark" : "light");
  let chosen;
  const read = () => {
    try {
      const kept = localStorage.getItem(KEY);
      chosen = ["light", "dark"].includes(kept) ? kept : undefined;
    } catch {
      // The browser keeps nothing: it lasts as long as the page.
    }
  };
  const show = () => {
    page.dataset.theme = chosen ?? ofSystem();
  };
  read();
  show();
  system.addEventListener("change", show);
  // From another tab.
  addEventListener("storage", () => {
    read();
    show();
  });
  document.addEventListener("click", (event) => {
    if (!event.target.closest("[data-switch-theme]")) return;
    const other = page.dataset.theme === "dark" ? "light" : "dark";
    chosen = other === ofSystem() ? undefined : other;
    show();
    try {
      if (chosen) localStorage.setItem(KEY, chosen);
      else localStorage.removeItem(KEY);
    } catch {
      // It lasts as long as the page.
    }
  });
}
