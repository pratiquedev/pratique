// Small conveniences on top of pages that work without JavaScript: one menu open at a time, menus
// that close on an outside click or Escape, filters that apply when ticked, copy buttons, and a warning
// before unsaved settings are lost.
"use strict";
document.documentElement.classList.add("js");

const menus = "details.row-menu, details.facet";
const openMenus = "details.row-menu[open], details.facet[open]";

function closeMenus(except) {
  for (const d of document.querySelectorAll(openMenus)) {
    if (d !== except && !d.contains(except)) d.open = false;
  }
}

document.addEventListener("toggle", (e) => {
  const d = e.target;
  if (d.matches && d.matches(menus) && d.open) closeMenus(d);
}, true);

document.addEventListener("click", (e) => {
  if (!e.target.closest(menus)) closeMenus(null);
});

document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  const open = document.querySelector(openMenus);
  if (!open) return;
  open.open = false;
  open.querySelector("summary").focus();
});

// A facet applies as soon as a box is ticked.
document.addEventListener("change", (e) => {
  const input = e.target;
  if (input.closest(".facet-menu") && input.form) input.form.requestSubmit();
});

document.addEventListener("click", async (e) => {
  const button = e.target.closest("[data-copy]");
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source || !navigator.clipboard) return;
  try {
    await navigator.clipboard.writeText(source.textContent.trim());
    const label = button.lastChild.textContent;
    button.lastChild.textContent = "Copied";
    setTimeout(() => { button.lastChild.textContent = label; }, 1500);
  } catch {
    // Copying can be refused, for example on plain HTTP. The text stays selectable.
  }
});

// Each code block on the Connect page gets a copy button. Without JavaScript the text stays selectable.
for (const [i, code] of document.querySelectorAll(".snippets pre > code").entries()) {
  code.id ||= "snippet-" + i;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "button button-small snippet-copy";
  button.dataset.copy = code.id;
  button.append("Copy");
  code.parentElement.after(button);
}

// Each setting saves on its own. Saving one leaves the page, so any other changed setting would be lost:
// mark changed rows, and let the browser warn before they go.
const unsaved = new Set();
for (const type of ["input", "change"]) {
  document.addEventListener(type, (e) => {
    const form = e.target.closest && e.target.closest("form.setting-row");
    if (!form) return;
    unsaved.add(form);
    form.classList.add("unsaved");
  });
}
document.addEventListener("submit", (e) => unsaved.delete(e.target));
window.addEventListener("beforeunload", (e) => {
  if (unsaved.size) e.preventDefault();
});
