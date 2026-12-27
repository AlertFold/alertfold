// The menu on the side, as it was left in the other pages: web/src/lib/menu.ts.
// Not a module, to run before anything is drawn.
{
  const page = document.documentElement;
  const fold = (folded) => {
    page.classList.toggle("folded", folded);
    const button = document.getElementById("fold");
    if (!button) return;
    button.setAttribute("aria-expanded", String(!folded));
    button.title = folded ? "Unfold the menu" : "Fold the menu";
    for (const link of document.querySelectorAll("#areas a")) {
      link.title = folded ? link.textContent.trim() : "";
    }
  };
  let folded = false;
  try {
    folded = localStorage.getItem("menu") === "folded";
  } catch {
    // The browser keeps nothing.
  }
  fold(folded);
  document.addEventListener("DOMContentLoaded", () => {
    fold(folded);
    document.getElementById("fold").addEventListener("click", () => {
      folded = !folded;
      fold(folded);
      try {
        localStorage.setItem("menu", folded ? "folded" : "open");
      } catch {
        // It lasts as long as the page.
      }
    });
  });
}
