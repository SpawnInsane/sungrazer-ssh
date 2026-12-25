/* Sungrazer SSH documentation — docs.sungrazer.dev */
(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  /* ------------------------------------------------------------ mobile sidebar */
  const menuToggle = $("#menu-toggle");
  const scrim = $("#sidebar-scrim");
  const sidebar = $("#sidebar");

  const setSidebar = (open) => {
    document.body.classList.toggle("sidebar-open", open);
    if (menuToggle) {
      menuToggle.setAttribute("aria-expanded", String(open));
      menuToggle.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
    }
    if (scrim) scrim.hidden = !open;
  };

  if (menuToggle) {
    menuToggle.addEventListener("click", () => setSidebar(!document.body.classList.contains("sidebar-open")));
  }
  if (scrim) scrim.addEventListener("click", () => setSidebar(false));
  if (sidebar) {
    sidebar.addEventListener("click", (event) => {
      if (event.target.closest("a") && window.innerWidth <= 900) setSidebar(false);
    });
  }

  /* ------------------------------------------------------------ copy code buttons */
  $$(".prose pre").forEach((pre) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-code";
    button.textContent = "Copy";
    button.setAttribute("aria-label", "Copy code block");
    button.addEventListener("click", async () => {
      const code = pre.querySelector("code")?.innerText ?? pre.innerText;
      try {
        await navigator.clipboard.writeText(code);
      } catch {
        const area = document.createElement("textarea");
        area.value = code;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        document.execCommand("copy");
        area.remove();
      }
      button.textContent = "Copied";
      button.classList.add("is-copied");
      window.setTimeout(() => {
        button.textContent = "Copy";
        button.classList.remove("is-copied");
      }, 1600);
    });
    pre.appendChild(button);
  });

  /* ------------------------------------------------------------ toc scrollspy */
  const tocLinks = $$(".toc-link");
  if (tocLinks.length && "IntersectionObserver" in window) {
    const headingToLink = new Map();
    tocLinks.forEach((link) => {
      const id = decodeURIComponent(link.getAttribute("href").slice(1));
      const heading = document.getElementById(id);
      if (heading) headingToLink.set(heading, link);
    });

    const visible = new Map();
    const spy = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) visible.set(entry.target, entry.boundingClientRect.top);
          else visible.delete(entry.target);
        });
        let current = null;
        for (const [heading] of visible) {
          if (!current || heading.getBoundingClientRect().top < current.getBoundingClientRect().top) current = heading;
        }
        if (!current) {
          const past = Array.from(headingToLink.keys()).filter((h) => h.getBoundingClientRect().top < 120);
          current = past.length ? past[past.length - 1] : null;
        }
        tocLinks.forEach((link) => link.classList.remove("is-active"));
        if (current) headingToLink.get(current)?.classList.add("is-active");
      },
      { rootMargin: "-84px 0px -70% 0px", threshold: 0 }
    );
    headingToLink.forEach((_, heading) => spy.observe(heading));
  }

  /* ------------------------------------------------------------ search */
  const dialog = $("#search-dialog");
  const input = $("#search-input");
  const results = $("#search-results");
  const hint = $("#search-hint");
  const trigger = $("#search-trigger");
  if (!dialog || !input || !results) return;

  let index = null;
  let loading = null;
  let selected = -1;

  const loadIndex = () => {
    if (index) return Promise.resolve(index);
    if (!loading) {
      loading = fetch("/search-index.json")
        .then((res) => {
          if (!res.ok) throw new Error(String(res.status));
          return res.json();
        })
        .then((data) => {
          index = Array.isArray(data) ? data : [];
          return index;
        })
        .catch(() => {
          index = [];
          return index;
        });
    }
    return loading;
  };

  const normalize = (value) => value.toLowerCase();

  const scoreEntry = (entry, terms) => {
    const title = normalize(entry.title);
    const headings = normalize((entry.headings || []).join(" "));
    const description = normalize(entry.description || "");
    const text = normalize(entry.text || "");
    let score = 0;
    for (const term of terms) {
      let termScore = 0;
      if (title === term) termScore += 30;
      else if (title.includes(term)) termScore += 14;
      if (headings.includes(term)) termScore += 7;
      if (description.includes(term)) termScore += 4;
      if (text.includes(term)) termScore += 1;
      if (!termScore) return 0;
      score += termScore;
    }
    return score;
  };

  const snippetFor = (entry, term) => {
    const base = entry.description || entry.text || "";
    const lowerText = normalize(entry.text || "");
    const idx = lowerText.indexOf(term);
    if (idx === -1) return base.slice(0, 150);
    const start = Math.max(0, idx - 40);
    const raw = (entry.text || "").slice(start, start + 150);
    return `${start > 0 ? "…" : ""}${raw}${raw.length === 150 ? "…" : ""}`;
  };

  const safeResultUrl = (value) => {
    if (typeof value !== "string") return null;
    if (value.startsWith("/") && !value.startsWith("//")) return value;
    if (value.startsWith("https://")) {
      try {
        const parsed = new URL(value);
        if (parsed.protocol === "https:" && parsed.origin !== "null") return value;
      } catch {
        return null;
      }
    }
    return null;
  };

  const stripText = (value) => String(value ?? "").replace(/[<>&"']/g, "");

  const renderEmpty = (message) => {
    const item = document.createElement("li");
    item.className = "search-empty";
    item.textContent = message;
    results.replaceChildren(item);
  };

  const setSelected = (next) => {
    const items = $$(".search-result", results);
    if (!items.length) return;
    selected = (next + items.length) % items.length;
    items.forEach((item, i) => {
      item.classList.toggle("is-selected", i === selected);
      item.setAttribute("aria-selected", i === selected ? "true" : "false");
    });
    items[selected].scrollIntoView({ block: "nearest" });
  };

  const runSearch = () => {
    if (!index) return;
    const query = input.value.trim();
    if (!query) {
      results.replaceChildren();
      selected = -1;
      return;
    }
    const terms = normalize(query).split(/\s+/).filter(Boolean);
    const scored = index
      .map((entry) => ({ entry, score: scoreEntry(entry, terms) }))
      .filter((item) => item.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 8);

    if (!scored.length) {
      renderEmpty(`No pages match “${stripText(query)}”. Try a shorter term.`);
      selected = -1;
      return;
    }

    selected = 0;
    results.replaceChildren(...scored.map(({ entry }, i) => {
      const item = document.createElement("li");
      item.className = `search-result${i === 0 ? " is-selected" : ""}`;
      item.setAttribute("role", "option");
      item.setAttribute("aria-selected", i === 0 ? "true" : "false");
      const link = document.createElement("a");
      const url = safeResultUrl(entry.url);
      if (url) link.href = url;
      else link.setAttribute("aria-disabled", "true");
      const title = document.createElement("strong");
      title.textContent = stripText(entry.title);
      const section = document.createElement("em");
      section.textContent = stripText(entry.section || "");
      title.append(" ", section);
      const snippet = document.createElement("span");
      snippet.textContent = stripText(snippetFor(entry, terms[0]));
      link.append(title, snippet);
      item.append(link);
      return item;
    }));
  };

  const openSearch = async () => {
    if (typeof dialog.showModal === "function") {
      if (!dialog.open) dialog.showModal();
    } else {
      dialog.setAttribute("open", "");
    }
    input.focus();
    input.select();
    if (hint) hint.dataset.idle = "true";
    await loadIndex();
    if (input.value.trim()) runSearch();
  };
  const closeSearch = () => {
    if (typeof dialog.close === "function" && dialog.open) dialog.close();
    else dialog.removeAttribute("open");
  };

  if (trigger) trigger.addEventListener("click", openSearch);

  document.addEventListener("keydown", (event) => {
    const target = event.target;
    const typing = target instanceof HTMLElement && (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable);
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      openSearch();
      return;
    }
    if (event.key === "/" && !typing && !dialog.open) {
      event.preventDefault();
      openSearch();
      return;
    }
    if (event.key === "Escape") {
      if (document.body.classList.contains("sidebar-open")) setSidebar(false);
      return;
    }
    if (!dialog.open) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setSelected(selected + 1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setSelected(selected - 1);
    } else if (event.key === "Enter") {
      const current = $(".search-result.is-selected a", results);
      if (current) {
        event.preventDefault();
        window.location.href = current.href;
      }
    }
  });

  input.addEventListener("input", () => {
    runSearch();
    if (hint) hint.setAttribute("aria-hidden", input.value.trim() ? "true" : "false");
  });

  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) closeSearch();
  });

  // Load the index in the background so the first search feels instant.
  const idle = window.requestIdleCallback || ((fn) => window.setTimeout(fn, 1200));
  idle(() => loadIndex());
})();
