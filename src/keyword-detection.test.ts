import { describe, expect, it } from "vitest";
import type { KeywordSet } from "./highlight";
import { KeywordDetector } from "./keyword-detection";

const encoder = new TextEncoder();
const bytes = (text: string) => encoder.encode(text);

function makeSet(
  name: string,
  id = name.toLowerCase().replace(/[^a-z0-9]+/g, "-"),
  detectionTerms?: string[],
): KeywordSet & { detectionTerms?: string[] } {
  return {
    id,
    name,
    enabled: true,
    rules: [],
    ...(detectionTerms ? { detectionTerms } : {}),
  };
}

const aurora = makeSet("AuroraOS", "aurora");
const helios = makeSet("Helios Network OS", "helios", ["HeliosOS", "HNOS"]);

describe("KeywordDetector", () => {
  it("selects a set from an early welcome banner and keeps global sets included", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("Welcome to AuroraOS 8.4.1\r\n"));
    expect(detector.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
  });

  it("selects from an OS identifier line after unrelated banner text", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("Unauthorized access is prohibited.\r\n"));
    detector.observe(bytes("AuroraOS release 9.2\r\n"));
    expect(detector.choice([aurora, makeSet("Other", "other")])).toEqual({
      ids: ["aurora"],
      includeGlobal: true,
    });
  });

  it("matches case-insensitively on whole tokens", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("WELCOME TO AURORAOS VERSION 9.2\r\n"));
    expect(detector.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
  });

  it("treats a standalone product name line as an OS identifier", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("AuroraOS\r\n"));
    expect(detector.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
  });

  it("derives vendor tokens from set names and drops generic name words", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("Helios version 3.1\r\n"));
    expect(detector.choice([makeSet("Helios Network OS", "helios")])).toEqual({
      ids: ["helios"],
      includeGlobal: true,
    });

    const generic = new KeywordDetector();
    generic.observe(bytes("Welcome to the router version 4.2\r\n"));
    expect(generic.choice([makeSet("Router Keywords", "router-keywords")])).toBe("global");
  });

  it("matches multi-word set names with or without decorations", () => {
    const decorated = new KeywordDetector();
    decorated.observe(bytes("=== Helios Network OS ===\r\n"));
    expect(decorated.choice([helios])).toEqual({ ids: ["helios"], includeGlobal: true });

    const versioned = new KeywordDetector();
    versioned.observe(bytes("=== Helios Network OS 4.0 ===\r\n"));
    expect(versioned.choice([helios])).toEqual({ ids: ["helios"], includeGlobal: true });
  });

  it("uses explicit detection terms as case-insensitive literal aliases", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("HNOS version 6.0\r\n"));
    expect(detector.choice([helios])).toEqual({ ids: ["helios"], includeGlobal: true });

    const regexish = makeSet("Pattern Set", "pattern", ["Aur.*", "(Aurora)+", "[A-Z]+"]);
    const literal = new KeywordDetector();
    literal.observe(bytes("Welcome to AuroraOS 8.4\r\n"));
    expect(literal.choice([regexish])).toBe("global");
  });

  it("does not derive vendor tokens from keyword rules", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("Welcome to AuroraOS 8.4.1\r\n"));
    const fromRules: KeywordSet = {
      id: "rules",
      name: "Generic List",
      enabled: true,
      rules: [
        { pattern: "AuroraOS", color: "#ffcc00", bold: true, caseSensitive: false },
        { pattern: "HeliosOS", color: "#ffcc00", bold: true, caseSensitive: false },
      ],
    };
    expect(detector.choice([fromRules])).toBe("global");
  });

  it("rejects hostnames, prompts, and echoed commands", () => {
    const detector = new KeywordDetector();
    detector.observe(
      bytes(
        [
          "auroraos-router login:",
          "admin@auroraos.example.com",
          "auroraos.example.com",
          "admin@box:~$ show version auroraos",
          "show version",
          "cat /etc/auroraos.conf",
          "auroraos:",
          "auroraos>",
        ].join("\r\n") + "\r\n",
      ),
    );
    expect(detector.choice([aurora])).toBe("global");
  });

  it("ignores plain output that merely mentions a token", () => {
    const detector = new KeywordDetector();
    detector.observe(
      bytes(
        [
          "interface auroraos0 is up",
          "logging auroraos events",
          "peer auroraos state established",
          "route via auroraos path active",
        ].join("\r\n") + "\r\n",
      ),
    );
    expect(detector.choice([aurora])).toBe("global");
  });

  it("returns the global default when evidence is ambiguous", () => {
    const shared = new KeywordDetector();
    shared.observe(bytes("Welcome to AuroraOS 8.4.1 and HeliosOS 3.2\r\n"));
    expect(shared.choice([aurora, helios])).toBe("global");

    const duplicateNames = new KeywordDetector();
    duplicateNames.observe(bytes("Welcome to AuroraOS 8.4.1\r\n"));
    expect(duplicateNames.choice([aurora, makeSet("AuroraOS", "aurora-copy")])).toBe("global");
  });

  it("returns the global default with no sets or no evidence", () => {
    const empty = new KeywordDetector();
    empty.observe(bytes("Welcome to AuroraOS 8.4.1\r\n"));
    expect(empty.choice([])).toBe("global");

    const quiet = new KeywordDetector();
    expect(quiet.choice([aurora, helios])).toBe("global");
  });

  it("keeps detector instances independent", () => {
    const first = new KeywordDetector();
    const second = new KeywordDetector();
    first.observe(bytes("Welcome to AuroraOS 8.4.1\r\n"));
    expect(first.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
    expect(second.choice([aurora])).toBe("global");
  });

  it("strips ANSI sequences and ignores OSC title content", () => {
    const titleOnly = new KeywordDetector();
    titleOnly.observe(bytes("\x1b]0;AuroraOS 8.4.1\x07"));
    expect(titleOnly.choice([aurora])).toBe("global");

    const colored = new KeywordDetector();
    colored.observe(bytes("Progress 10%\r"));
    colored.observe(bytes("\x1b[1;32mWelcome to AuroraOS 8.4.1\x1b[0m\r\n"));
    expect(colored.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
  });

  it("decodes split UTF-8 and ANSI sequences across chunks", () => {
    const detector = new KeywordDetector();
    const payload = bytes("\x1b[32mWelcome to AuroraOS — version 8.4.1\x1b[0m\r\n");
    for (const byte of payload) detector.observe(new Uint8Array([byte]));
    expect(detector.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
  });

  it("bounds the early observation window and line length", () => {
    const late = new KeywordDetector();
    late.observe(bytes("noise line\r\n".repeat(6000)));
    late.observe(bytes("Welcome to AuroraOS 8.4.1\r\n"));
    expect(late.choice([aurora])).toBe("global");

    const early = new KeywordDetector();
    early.observe(bytes("Welcome to AuroraOS 8.4.1\r\n" + "noise line\r\n".repeat(12000)));
    expect(early.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });

    const longLine = new KeywordDetector();
    longLine.observe(bytes("a".repeat(600) + " Welcome to AuroraOS 8.4.1\r\n"));
    expect(longLine.choice([aurora])).toBe("global");
  });

  it("matches SSH software strings through underscore token boundaries even when late", () => {
    const nimbus = makeSet("NimbusOS", "nimbus");
    const detector = new KeywordDetector();
    detector.observe(bytes("noise line\r\n".repeat(6000)));
    detector.observeSoftware("SSH-2.0-NimbusOS_7.2");
    expect(detector.choice([nimbus])).toEqual({ ids: ["nimbus"], includeGlobal: true });

    const direct = new KeywordDetector();
    direct.observeSoftware("nimbusos_7.2");
    expect(direct.choice([nimbus])).toEqual({ ids: ["nimbus"], includeGlobal: true });

    const prefixed = new KeywordDetector();
    prefixed.observeSoftware("SSH-2.0-HNOS_6.0");
    expect(prefixed.choice([helios])).toEqual({ ids: ["helios"], includeGlobal: true });
  });

  it("matches software identifiers whose tokens begin with a command verb", () => {
    const echo = makeSet("Echo OS", "echo");
    const detector = new KeywordDetector();
    detector.observeSoftware("SSH-2.0-echo_7.2");
    expect(detector.choice([echo])).toEqual({ ids: ["echo"], includeGlobal: true });

    const display = makeSet("Display OS", "display");
    const direct = new KeywordDetector();
    direct.observeSoftware("display_3.4");
    expect(direct.choice([display])).toEqual({ ids: ["display"], includeGlobal: true });

    const banner = new KeywordDetector();
    banner.observe(bytes("echo Echo OS 8.4.1\r\n"));
    expect(banner.choice([echo])).toBe("global");
  });

  it("does not treat hostnames passed as software strings as banners", () => {
    const detector = new KeywordDetector();
    detector.observeSoftware("auroraos.example.com");
    detector.observeSoftware("user-auroraos");
    expect(detector.choice([aurora])).toBe("global");
  });

  it("keeps observeSoftware bounded and independent of the byte parser state", () => {
    const bounded = new KeywordDetector();
    bounded.observeSoftware("x".repeat(5000) + " AuroraOS 8.4.1");
    expect(bounded.choice([aurora])).toBe("global");

    const interleaved = new KeywordDetector();
    interleaved.observe(bytes("\x1b["));
    interleaved.observeSoftware("unrelated");
    interleaved.observe(bytes("32mWelcome to AuroraOS 8.4.1\x1b[0m\r\n"));
    expect(interleaved.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
  });

  it("re-evaluates the same observations against whichever sets are passed", () => {
    const detector = new KeywordDetector();
    detector.observe(bytes("Welcome to AuroraOS 8.4.1\r\n"));
    expect(detector.choice([aurora])).toEqual({ ids: ["aurora"], includeGlobal: true });
    expect(detector.choice([helios])).toBe("global");
    expect(detector.choice([aurora, helios])).toEqual({ ids: ["aurora"], includeGlobal: true });
  });
});
