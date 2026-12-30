// The code highlighter, loaded on first use and only with the grammars Orion scans.
type Token = { content: string; htmlStyle?: Record<string, string> | string };
export type Highlighted = { content: string; style: Record<string, string> }[][];

const LANGS: Record<string, () => Promise<unknown>> = {
  javascript: () => import("shiki/langs/javascript.mjs"),
  typescript: () => import("shiki/langs/typescript.mjs"),
  python: () => import("shiki/langs/python.mjs"),
  java: () => import("shiki/langs/java.mjs"),
  go: () => import("shiki/langs/go.mjs"),
  json: () => import("shiki/langs/json.mjs"),
};
const ALIAS: Record<string, string> = { js: "javascript", jsx: "javascript", ts: "typescript", tsx: "typescript", py: "python", golang: "go" };

// eslint-disable-next-line @typescript-eslint/no-explicit-any
let core: Promise<any> | null = null;
const ready = new Set<string>();

function styleOf(raw: Token["htmlStyle"]): Record<string, string> {
  if (!raw) return {};
  if (typeof raw !== "string") return raw;
  const out: Record<string, string> = {};
  for (const part of raw.split(";")) {
    const i = part.indexOf(":");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

/** Tokens per line with a light colour and a `--shiki-dark` one, or null when the language is not covered. */
export async function highlight(lines: string[], language: string | null): Promise<Highlighted | null> {
  const lang = language ? (ALIAS[language] ?? language) : null;
  if (!lang || !LANGS[lang]) return null;
  core ??= Promise.all([
    import("shiki/core"),
    import("shiki/engine/javascript"),
    import("shiki/themes/github-light.mjs"),
    import("shiki/themes/github-dark.mjs"),
  ]).then(([shiki, engine, light, dark]) =>
    shiki.createHighlighterCore({ themes: [light.default, dark.default], langs: [], engine: engine.createJavaScriptRegexEngine() }),
  );
  const hl = await core;
  if (!ready.has(lang)) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await hl.loadLanguage(((await LANGS[lang]()) as any).default);
    ready.add(lang);
  }
  const out = hl.codeToTokens(lines.join("\n"), { lang, themes: { light: "github-light", dark: "github-dark" } });
  return (out.tokens as Token[][]).map((line) => line.map((t) => ({ content: t.content, style: styleOf(t.htmlStyle) })));
}
