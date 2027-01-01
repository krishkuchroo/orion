// Text contrast, computed from tokens.css itself: at least 4.5 to 1 (WCAG AA). The app has one dark theme.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const css = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "tokens.css"), "utf8");

function block(after: string): Record<string, string> {
  const start = css.indexOf("{", css.indexOf(after));
  const body = css.slice(start + 1, css.indexOf("}", start));
  const out: Record<string, string> = {};
  for (const m of body.matchAll(/(--[\w-]+):\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

const tokens = block(":root {");

function luminance(hex: string): number {
  const n = parseInt(hex.slice(1), 16);
  const [r, g, b] = [n >> 16, (n >> 8) & 255, n & 255].map((v) => {
    const c = v / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// [text, background]: every pairing the stylesheet uses for text.
const PAIRS: [string, string][] = [
  ["--ink", "--bg"], ["--ink", "--surface"], ["--ink", "--sunken"], ["--ink", "--raise"], ["--ink", "--mark"],
  ["--ink-2", "--surface"], ["--ink-2", "--sunken"], ["--ink-2", "--bg"], ["--ink-2", "--raise"],
  ["--muted", "--surface"], ["--muted", "--bg"], ["--muted", "--sunken"], ["--muted", "--raise"],
  ["--accent", "--surface"], ["--accent", "--bg"], ["--accent", "--accent-soft"], ["--accent-ink", "--accent"],
  ["--confirm", "--confirm-soft"], ["--confirm", "--surface"], ["--confirm", "--sunken"],
  ["--unclear", "--unclear-soft"], ["--unclear", "--surface"], ["--unclear", "--sunken"],
  ["--reject", "--reject-soft"],
  ["--failed", "--failed-soft"], ["--failed", "--surface"],
  ["--ok", "--ok-soft"], ["--ok", "--surface"],
  ["--source", "--source-soft"], ["--source", "--sunken"],
  ["--step", "--step-soft"], ["--step", "--sunken"],
];

describe("colour tokens", () => {
  it.each(PAIRS)("%s on %s is at least 4.5 to 1", (fg, bg) => {
    expect(contrast(tokens[fg], tokens[bg])).toBeGreaterThanOrEqual(4.5);
  });

  it("never sets text below 15px", () => {
    const sizes = [...css.matchAll(/--(?:text[\w-]*|mono-size):\s*(\d+)px/g)].map((m) => Number(m[1]));
    expect(sizes.length).toBeGreaterThanOrEqual(5);
    expect(Math.min(...sizes)).toBeGreaterThanOrEqual(15);
  });
});
