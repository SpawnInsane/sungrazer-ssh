/* Sungrazer SSH — roadmap page filters */
(() => {
  "use strict";

  const toolbar = document.querySelector("[data-roadmap-toolbar]");
  if (!toolbar) return;

  const chips = Array.from(toolbar.querySelectorAll("[data-filter-status]"));
  const select = toolbar.querySelector("[data-filter-category]");
  const countLabel = toolbar.querySelector("[data-roadmap-count]");
  const clearButton = toolbar.querySelector("[data-roadmap-clear]");
  const noResults = document.querySelector("[data-roadmap-no-results]");
  const rows = Array.from(document.querySelectorAll(".roadmap-items > li.roadmap-item"));
  const milestones = Array.from(document.querySelectorAll("[data-milestone]"));
  const jumps = Array.from(document.querySelectorAll("[data-jump]"));
  if (!chips.length || !select || !countLabel || !clearButton || !rows.length) return;

  const total = rows.length;
  const statuses = new Set(chips.map((chip) => chip.dataset.filterStatus));
  const categories = new Set(Array.from(select.options).map((option) => option.value));
  const state = { status: "all", category: "all" };

  try {
    const params = new URLSearchParams(window.location.search);
    const requestedStatus = params.get("status");
    const requestedCategory = params.get("category");
    if (requestedStatus && statuses.has(requestedStatus)) state.status = requestedStatus;
    if (requestedCategory && categories.has(requestedCategory)) state.category = requestedCategory;
  } catch {
    /* ignore unreadable query strings */
  }

  const itemsLabel = (count) => `${count} item${count === 1 ? "" : "s"}`;

  function writeUrl() {
    try {
      const params = new URLSearchParams(window.location.search);
      if (state.status === "all") params.delete("status");
      else params.set("status", state.status);
      if (state.category === "all") params.delete("category");
      else params.set("category", state.category);
      const query = params.toString();
      window.history.replaceState(
        null,
        "",
        `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`
      );
    } catch {
      /* history can be unavailable on file:// or sandboxed frames */
    }
  }

  function apply({ updateUrl = false } = {}) {
    let visible = 0;
    rows.forEach((row) => {
      const matches =
        (state.status === "all" || row.dataset.status === state.status) &&
        (state.category === "all" || row.dataset.category === state.category);
      row.hidden = !matches;
      if (matches) visible += 1;
    });

    milestones.forEach((milestone) => {
      const hasVisible = Array.from(milestone.querySelectorAll(".roadmap-items > li.roadmap-item")).some(
        (row) => !row.hidden
      );
      milestone.hidden = !hasVisible;
      const jump = jumps.find((item) => item.dataset.jump === milestone.dataset.milestone);
      if (jump) jump.hidden = !hasVisible;
    });

    chips.forEach((chip) => {
      chip.setAttribute("aria-pressed", String(chip.dataset.filterStatus === state.status));
    });
    select.value = state.category;

    const filtering = state.status !== "all" || state.category !== "all";
    clearButton.hidden = !filtering;
    if (noResults) noResults.hidden = visible !== 0;
    countLabel.textContent = filtering
      ? `Showing ${visible} of ${itemsLabel(total)}`
      : `Showing all ${itemsLabel(total)}`;

    if (updateUrl) writeUrl();
  }

  chips.forEach((chip) => {
    chip.addEventListener("click", () => {
      state.status = chip.dataset.filterStatus;
      apply({ updateUrl: true });
    });
  });

  select.addEventListener("change", () => {
    state.category = select.value;
    apply({ updateUrl: true });
  });

  clearButton.addEventListener("click", () => {
    state.status = "all";
    state.category = "all";
    apply({ updateUrl: true });
    const allChip = chips.find((chip) => chip.dataset.filterStatus === "all");
    if (allChip) allChip.focus();
  });

  // The toolbar ships hidden so it never renders as dead controls without JavaScript.
  apply();
  toolbar.hidden = false;
})();
