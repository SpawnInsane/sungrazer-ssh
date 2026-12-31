/* Sungrazer SSH — sungrazer.dev */
(() => {
  "use strict";

  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  document.documentElement.classList.remove("no-js");

  /* ------------------------------------------------------------ version badge + direct downloads */
  const REPO = "SpawnInsane/sungrazer-ssh";
  const CACHE_KEY = "sungrazer:latest-release:v4";
  // The deploy workflow stamps the latest stable tag into index.html before
  // upload; reuse that prerendered badge as the fallback instead of keeping a
  // second hard-coded copy here that goes stale between releases.
  const FALLBACK = $("[data-version]")?.textContent?.trim() || "";

  // The release workflows stage version-less copies of each installer beside
  // the versioned files; the HTML fallback links use
  // releases/latest/download/<alias> so they keep working across releases even
  // without JavaScript. The suffix patterns stay as a fallback for releases
  // published before the aliases existed.
  const DOWNLOAD_PATTERNS = {
    windows: { alias: "Sungrazer.SSH_x64-setup.exe", pattern: /x64-setup\.exe$/i },
    macos: { alias: "Sungrazer.SSH_universal.dmg", pattern: /universal\.dmg$/i },
    linux: { alias: "Sungrazer.SSH_amd64.AppImage", pattern: /amd64\.AppImage$/i },
  };

  function paintVersion(version) {
    if (!version) return;
    $$("[data-version]").forEach((el) => {
      el.textContent = version;
    });
  }

  function paintDownloads(downloads) {
    if (!downloads) return;
    for (const [platform, href] of Object.entries(downloads)) {
      if (!href) continue;
      $$(`[data-platform="${platform}"]`).forEach((link) => {
        link.href = href;
      });
    }
  }

  function pickPlatformAssets(assets) {
    const downloads = {};
    if (!Array.isArray(assets)) return downloads;
    const usable = assets.filter(
      (item) =>
        item &&
        typeof item.name === "string" &&
        typeof item.browser_download_url === "string" &&
        !item.name.endsWith(".sig")
    );
    for (const [platform, { alias, pattern }] of Object.entries(DOWNLOAD_PATTERNS)) {
      const asset = usable.find((item) => item.name === alias) || usable.find((item) => pattern.test(item.name));
      if (asset) downloads[platform] = asset.browser_download_url;
    }
    return downloads;
  }

  // GitHub appends a generated commit list and full-changelog link to the
  // release body after the notes from body.md; keep only the written notes.
  const GENERATED_NOTE_HEADINGS = ["## What's Changed", "## New Contributors"];

  function authoredReleaseNotes(body) {
    const lines = String(body || "").split(/\r?\n/);
    const generated = lines.findIndex((line) => {
      const heading = line.trim();
      return GENERATED_NOTE_HEADINGS.includes(heading) || heading.startsWith("**Full Changelog**:");
    });
    return (generated < 0 ? lines : lines.slice(0, generated)).join("\n");
  }

  // Turn the release body's bullet list into short plain-text highlights for
  // the landing page; formatting markers are stripped, never injected as HTML.
  function extractReleaseNotes(body) {
    const notes = [];
    for (const line of authoredReleaseNotes(body).split(/\r?\n/)) {
      const match = /^\s*[-*]\s+(.*\S)\s*$/.exec(line);
      if (match) notes.push(match[1]);
    }
    return notes;
  }

  function stripMarkdown(text) {
    return String(text)
      .replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1")
      .replace(/\[([^\]]+)\]\([^)]*\)/g, "$1")
      .replace(/`([^`]+)`/g, "$1")
      .replace(/\*\*([^*]+)\*\*/g, "$1")
      .replace(/\*([^*]+)\*/g, "$1")
      .replace(/_([^_]+)_/g, "$1")
      .trim();
  }

  function paintWhatsNew(release) {
    const section = $("#whats-new");
    if (!section || !release) return;
    const list = $("[data-release-notes]", section);
    const notes = Array.isArray(release.notes) ? release.notes : [];
    list.innerHTML = "";
    notes.slice(0, 6).forEach((note) => {
      const text = stripMarkdown(note);
      if (!text) return;
      const item = document.createElement("li");
      item.textContent = text;
      list.appendChild(item);
    });
    if (!list.children.length) {
      section.hidden = true;
      return;
    }
    $$("[data-release-version]", section).forEach((el) => {
      el.textContent = release.version || FALLBACK;
    });
    const link = $("[data-release-link]", section);
    if (link && release.htmlUrl) link.href = release.htmlUrl;
    section.hidden = false;
  }

  function readCachedRelease() {
    try {
      const raw = sessionStorage.getItem(CACHE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed.version !== "string") return null;
      if (Date.now() - parsed.at > 30 * 60 * 1000) return null;
      return parsed;
    } catch {
      return null;
    }
  }

  function writeCachedRelease(release) {
    try {
      sessionStorage.setItem(CACHE_KEY, JSON.stringify({ ...release, at: Date.now() }));
    } catch {
      /* storage can be unavailable in private modes */
    }
  }

  async function loadLatestRelease() {
    const cached = readCachedRelease();
    if (cached) {
      paintVersion(cached.version);
      paintDownloads(cached.downloads);
      paintWhatsNew(cached);
      return;
    }
    try {
      const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
        headers: { Accept: "application/vnd.github+json" },
      });
      if (!res.ok) throw new Error(`GitHub responded ${res.status}`);
      const data = await res.json();
      const version = typeof data.tag_name === "string" && data.tag_name ? data.tag_name : null;
      if (!version) throw new Error("No tag on latest release");
      const downloads = pickPlatformAssets(data.assets);
      const release = {
        version,
        downloads,
        notes: extractReleaseNotes(data.body),
        htmlUrl: typeof data.html_url === "string" ? data.html_url : "",
      };
      paintVersion(version);
      paintDownloads(downloads);
      paintWhatsNew(release);
      writeCachedRelease(release);
    } catch {
      paintVersion(FALLBACK);
    }
  }
  paintVersion(FALLBACK);
  loadLatestRelease();

  /* ------------------------------------------------------------ nav */
  const nav = $("#site-nav");
  const navToggle = $("#nav-toggle");
  const navLinks = $("#nav-links");

  const onScroll = () => nav.classList.toggle("is-scrolled", window.scrollY > 12);
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });

  const closeMenu = () => {
    nav.classList.remove("is-open");
    navToggle.setAttribute("aria-expanded", "false");
    navToggle.setAttribute("aria-label", "Open menu");
  };

  navToggle.addEventListener("click", () => {
    const open = nav.classList.toggle("is-open");
    navToggle.setAttribute("aria-expanded", String(open));
    navToggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  });
  navLinks.addEventListener("click", (event) => {
    if (event.target.closest("a")) closeMenu();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && nav.classList.contains("is-open")) {
      closeMenu();
      navToggle.focus();
    }
  });
  window.addEventListener("resize", () => {
    if (window.innerWidth > 820) closeMenu();
  });

  /* ------------------------------------------------------------ reveal on scroll */
  const revealItems = $$("[data-reveal]");
  const revealNow = (el) => el.classList.add("is-visible");
  if (reduceMotion || !("IntersectionObserver" in window)) {
    revealItems.forEach(revealNow);
  } else {
    // Anything already inside the first viewport appears immediately instead of waiting
    // for the observer's first callback, so the hero never renders blank on slow frames.
    const viewport = window.innerHeight;
    revealItems.forEach((el) => {
      const rect = el.getBoundingClientRect();
      if (rect.top < viewport * 0.94 && rect.bottom > 0) revealNow(el);
    });
    const revealObserver = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) {
            revealNow(entry.target);
            revealObserver.unobserve(entry.target);
          }
        });
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.12 }
    );
    revealItems.forEach((el) => {
      if (!el.classList.contains("is-visible")) revealObserver.observe(el);
    });
  }

  /* ------------------------------------------------------------ hero starfield */
  const canvas = $("#hero-stars");
  const hero = $(".hero");
  if (canvas && hero) {
    const ctx = canvas.getContext("2d");
    let stars = [];
    let width = 0;
    let height = 0;
    let rafId = 0;
    let visible = true;
    let shootTimer = 0;
    let shootingStar = null;

    const seedStars = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = hero.getBoundingClientRect();
      width = rect.width;
      height = rect.height;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const count = Math.min(220, Math.round((width * height) / 9000));
      stars = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        r: Math.random() * 1.25 + 0.25,
        base: Math.random() * 0.45 + 0.12,
        speed: Math.random() * 0.018 + 0.004,
        phase: Math.random() * Math.PI * 2,
        warm: Math.random() < 0.16,
        drift: Math.random() * 0.05 + 0.008,
      }));
    };

    const draw = (time) => {
      ctx.clearRect(0, 0, width, height);
      for (const star of stars) {
        const twinkle = 0.55 + 0.45 * Math.sin(star.phase + time * star.speed);
        ctx.globalAlpha = Math.min(1, star.base * (0.55 + twinkle * 0.7));
        ctx.fillStyle = star.warm ? "#ffd9a8" : "#cfe6ff";
        ctx.beginPath();
        ctx.arc(star.x, star.y, star.r, 0, Math.PI * 2);
        ctx.fill();

        if (!reduceMotion) {
          star.y -= star.drift;
          if (star.y < -2) {
            star.y = height + 2;
            star.x = Math.random() * width;
          }
        }
      }
      ctx.globalAlpha = 1;

      if (!reduceMotion) {
        // An occasional meteor sweeping the hero — restrained, never looping constantly.
        if (!shootingStar && time - shootTimer > 5200 && Math.random() < 0.012) {
          shootTimer = time;
          shootingStar = {
            x: width * (0.35 + Math.random() * 0.5),
            y: height * (0.05 + Math.random() * 0.3),
            vx: -(4.2 + Math.random() * 2.4),
            vy: 2.2 + Math.random() * 1.6,
            life: 1,
            len: 110 + Math.random() * 70,
          };
        }
        if (shootingStar) {
          const s = shootingStar;
          s.x += s.vx;
          s.y += s.vy;
          s.life -= 0.018;
          const mag = Math.hypot(s.vx, s.vy);
          const tailX = s.x - (s.vx / mag) * s.len;
          const tailY = s.y - (s.vy / mag) * s.len;
          const gradient = ctx.createLinearGradient(s.x, s.y, tailX, tailY);
          gradient.addColorStop(0, `rgba(255, 248, 230, ${Math.max(0, s.life) * 0.85})`);
          gradient.addColorStop(0.35, `rgba(142, 240, 201, ${Math.max(0, s.life) * 0.35})`);
          gradient.addColorStop(1, "rgba(142, 240, 201, 0)");
          ctx.strokeStyle = gradient;
          ctx.lineWidth = 1.4;
          ctx.beginPath();
          ctx.moveTo(s.x, s.y);
          ctx.lineTo(tailX, tailY);
          ctx.stroke();
          if (s.life <= 0) shootingStar = null;
        }
      }
    };

    const frame = (time) => {
      draw(time);
      rafId = window.requestAnimationFrame(frame);
    };

    const start = () => {
      if (rafId || reduceMotion) return;
      rafId = window.requestAnimationFrame(frame);
    };
    const stop = () => {
      if (!rafId) return;
      window.cancelAnimationFrame(rafId);
      rafId = 0;
    };

    seedStars();
    draw(0);

    if (reduceMotion) {
      // Static star field, redrawn only on resize.
    } else if ("IntersectionObserver" in window) {
      const heroObserver = new IntersectionObserver(
        (entries) => {
          visible = entries[0].isIntersecting && !document.hidden;
          if (visible) start();
          else stop();
        },
        { threshold: 0.02 }
      );
      heroObserver.observe(hero);
      document.addEventListener("visibilitychange", () => {
        if (document.hidden) stop();
        else if (visible) start();
      });
    } else {
      start();
    }

    let resizeTimer = 0;
    window.addEventListener("resize", () => {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        seedStars();
        draw(0);
      }, 150);
    });
  }

  /* ------------------------------------------------------------ hero frame parallax tilt */
  const frame = $("#app-frame");
  const visual = $(".hero-visual");
  const finePointer = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
  if (frame && visual && finePointer && !reduceMotion) {
    let targetX = 0;
    let targetY = 0;
    let currentX = 0;
    let currentY = 0;
    let tilting = false;
    let tiltRaf = 0;

    const render = () => {
      currentX += (targetX - currentX) * 0.09;
      currentY += (targetY - currentY) * 0.09;
      frame.style.setProperty("--ry", `${currentX.toFixed(2)}deg`);
      frame.style.setProperty("--rx", `${currentY.toFixed(2)}deg`);
      if (Math.abs(targetX - currentX) > 0.02 || Math.abs(targetY - currentY) > 0.02) {
        tiltRaf = window.requestAnimationFrame(render);
      } else {
        tilting = false;
      }
    };
    const kick = () => {
      if (!tilting) {
        tilting = true;
        tiltRaf = window.requestAnimationFrame(render);
      }
    };

    visual.addEventListener("pointermove", (event) => {
      const rect = visual.getBoundingClientRect();
      const px = (event.clientX - rect.left) / rect.width - 0.5;
      const py = (event.clientY - rect.top) / rect.height - 0.5;
      targetX = px * 6;
      targetY = -py * 5;
      kick();
    });
    visual.addEventListener("pointerleave", () => {
      targetX = 0;
      targetY = 0;
      kick();
    });
  }

  /* ------------------------------------------------------------ security badge demo */
  const BADGE_STATES = {
    pq: {
      label: "(AEAD) SHA2-256",
      desc: "Teal glow and a PQ Key Exchange line when OpenSSH debug telemetry displays a post-quantum hybrid such as mlkem768x25519-sha256 or sntrup761x25519-sha512. That telemetry is display-only, not trustworthy attestation — remote output can imitate the lines. It reports key exchange only — the host signature is not verified and user authentication is marked unverified.",
      kex: [
        ["Key exchange", "mlkem768x25519-sha256"],
        ["Cipher", "chacha20-poly1305"],
        ["Host key", "ssh-ed25519 · algorithm only"],
      ],
    },
    legacy: {
      label: "(CBC) hmac-sha1",
      desc: "The badge turns amber whenever a legacy cipher or MAC is in use — CBC, 3DES, RC4, MD5, or SHA-1 — so old devices stand out. This legacy warning is separate from classical migration guidance such as the tooltip's NIST advisory for standalone Ed25519 and P-256 host signatures and P-256 ECDH.",
      kex: [
        ["Key exchange", "curve25519-sha256"],
        ["Cipher", "aes128-cbc · hmac-sha1"],
        ["Host key", "ssh-rsa (SHA-1)"],
      ],
    },
    plain: {
      label: "UNENCRYPTED",
      desc: "Telnet, raw TCP, and serial consoles are labelled Unencrypted, because those transports have no encryption at all.",
      kex: [
        ["Transport", "Telnet · raw TCP · serial"],
        ["Encryption", "none"],
        ["Host key", "not applicable"],
      ],
    },
  };

  const badgeDemo = $("#statusbar-demo");
  if (badgeDemo) {
    const label = $(".sec-label", badgeDemo);
    const desc = $("#badge-desc");
    const kexList = $("#kex-detail");
    const segButtons = $$("[data-badge-state]");

    const applyBadgeState = (state) => {
      const config = BADGE_STATES[state];
      if (!config) return;
      badgeDemo.dataset.state = state;
      label.textContent = config.label;
      desc.textContent = config.desc;
      kexList.innerHTML = config.kex
        .map(([key, value]) => `<div><dt>${key}</dt><dd>${value}</dd></div>`)
        .join("");
      segButtons.forEach((btn) => {
        const active = btn.dataset.badgeState === state;
        btn.setAttribute("aria-selected", String(active));
        btn.tabIndex = active ? 0 : -1;
      });
    };

    segButtons.forEach((btn) => {
      btn.addEventListener("click", () => applyBadgeState(btn.dataset.badgeState));
      btn.addEventListener("keydown", (event) => {
        if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
        event.preventDefault();
        const index = segButtons.indexOf(btn);
        const next = segButtons[(index + (event.key === "ArrowRight" ? 1 : -1) + segButtons.length) % segButtons.length];
        next.focus();
        applyBadgeState(next.dataset.badgeState);
      });
    });
  }

  /* ------------------------------------------------------------ showcase tabs */
  const tablist = $(".showcase-tabs");
  if (tablist) {
    const tabs = $$("[role='tab']", tablist);
    const panels = $$("[data-panel]", $(".showcase-panels"));

    const activateTab = (tab, focus = false) => {
      const name = tab.dataset.tab;
      tabs.forEach((t) => {
        const active = t === tab;
        t.setAttribute("aria-selected", String(active));
        t.tabIndex = active ? 0 : -1;
      });
      panels.forEach((panel) => {
        const active = panel.dataset.panel === name;
        panel.hidden = !active;
        panel.classList.toggle("is-active", active);
      });
      if (focus) tab.focus();
    };

    tabs.forEach((tab) => {
      tab.addEventListener("click", () => activateTab(tab));
      tab.addEventListener("keydown", (event) => {
        const keys = ["ArrowRight", "ArrowLeft", "Home", "End"];
        if (!keys.includes(event.key)) return;
        event.preventDefault();
        const index = tabs.indexOf(tab);
        let nextIndex = index;
        if (event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
        if (event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
        if (event.key === "Home") nextIndex = 0;
        if (event.key === "End") nextIndex = tabs.length - 1;
        activateTab(tabs[nextIndex], true);
      });
    });
  }

  /* ------------------------------------------------------------ screenshot lightbox */
  const lightbox = $("#lightbox");
  const lightboxImg = $("#lightbox-img");
  const lightboxCaption = $("#lightbox-caption");
  const lightboxClose = $("#lightbox-close");

  if (lightbox && typeof lightbox.showModal === "function") {
    $$(".zoom-shot").forEach((button) => {
      button.addEventListener("click", () => {
        const img = $("img", button);
        const caption = button.closest("figure")?.querySelector("figcaption")?.textContent?.trim() || img.alt;
        lightboxImg.src = img.currentSrc || img.src;
        lightboxImg.alt = img.alt;
        lightboxCaption.textContent = caption;
        lightbox.showModal();
      });
    });
    lightboxClose.addEventListener("click", () => lightbox.close());
    lightbox.addEventListener("click", (event) => {
      if (event.target === lightbox) lightbox.close();
    });
    lightbox.addEventListener("close", () => {
      lightboxImg.removeAttribute("src");
    });
  }

  /* ------------------------------------------------------------ sync checkout */
  const checkoutButtons = $$("[data-sync-checkout]");
  if (checkoutButtons.length) {
    const SYNC_CHECKOUT_ENDPOINT = "https://sync.sungrazer.dev/v1/checkout";
    const checkoutStatus = $("#sync-checkout-status");
    const setCheckoutStatus = (message) => {
      if (checkoutStatus) checkoutStatus.textContent = message || "";
    };
    checkoutButtons.forEach((button) => {
      button.addEventListener("click", async () => {
        if (button.disabled) return;
        button.disabled = true;
        setCheckoutStatus("Opening secure Stripe Checkout...");
        try {
          const res = await fetch(SYNC_CHECKOUT_ENDPOINT, {
            method: "POST",
            headers: { Accept: "application/json" },
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok || typeof data.url !== "string" || !data.url.startsWith("https://")) {
            throw new Error(data.error || `Checkout responded ${res.status}`);
          }
          setCheckoutStatus("Redirecting to Stripe Checkout...");
          window.location.assign(data.url);
        } catch {
          button.disabled = false;
          setCheckoutStatus(
            "Checkout is unavailable right now. Try again in a moment, or use the free cloud-folder or WebDAV sync options in Settings → Sync."
          );
        }
      });
    });
  }
})();
