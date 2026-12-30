// Hash routes. `parse` and `build` are each other's inverse for every route the app has.

export type Route =
  | { name: "home" }
  | { name: "findings"; run: string }
  | { name: "finding"; run: string; n: number }
  | { name: "ask"; run: string; finding?: number }
  | { name: "graph"; run: string; path?: string; flow?: string }
  | { name: "scan"; run: string }
  | { name: "reviews" }
  | { name: "review"; id: string }
  | { name: "settings" }
  | { name: "notfound"; hash: string };

const enc = encodeURIComponent;

function withQuery(base: string, params: Record<string, string | number | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== "")
    .map(([k, v]) => `${k}=${enc(String(v))}`);
  return parts.length ? `${base}?${parts.join("&")}` : base;
}

export function build(route: Route): string {
  switch (route.name) {
    case "home":
      return "#/";
    case "findings":
      return `#/r/${enc(route.run)}/findings`;
    case "finding":
      return `#/r/${enc(route.run)}/findings/${route.n}`;
    case "ask":
      return withQuery(`#/r/${enc(route.run)}/ask`, { finding: route.finding });
    case "graph":
      return withQuery(`#/r/${enc(route.run)}/graph`, { path: route.path, flow: route.flow });
    case "scan":
      return `#/r/${enc(route.run)}/scan`;
    case "reviews":
      return "#/reviews";
    case "review":
      return `#/reviews/${enc(route.id)}`;
    case "settings":
      return "#/settings";
    case "notfound":
      return route.hash;
  }
}

function decode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

export function parse(hash: string): Route {
  const raw = hash.replace(/^#/, "");
  const [pathPart, queryPart = ""] = raw.split("?", 2);
  const parts = pathPart.split("/").filter(Boolean).map(decode);
  const q = new URLSearchParams(queryPart);
  const miss: Route = { name: "notfound", hash };

  if (parts.length === 0) return { name: "home" };
  if (parts[0] === "settings" && parts.length === 1) return { name: "settings" };
  if (parts[0] === "reviews") {
    if (parts.length === 1) return { name: "reviews" };
    return parts.length === 2 ? { name: "review", id: parts[1] } : miss;
  }
  if (parts[0] === "r" && parts.length >= 2) {
    const run = parts[1];
    const [screen, extra] = [parts[2], parts[3]];
    if (parts.length === 2) return { name: "findings", run }; // opening a run goes to its findings
    if (screen === "findings" && parts.length === 3) return { name: "findings", run };
    if (screen === "findings" && parts.length === 4 && /^\d+$/.test(extra)) return { name: "finding", run, n: Number(extra) };
    if (parts.length !== 3) return miss;
    if (screen === "ask") {
      const f = q.get("finding");
      return f && /^\d+$/.test(f) ? { name: "ask", run, finding: Number(f) } : { name: "ask", run };
    }
    if (screen === "graph") {
      const route: Route = { name: "graph", run };
      if (q.get("path")) route.path = q.get("path")!;
      if (q.get("flow")) route.flow = q.get("flow")!;
      return route;
    }
    if (screen === "scan") return { name: "scan", run };
  }
  return miss;
}

/** The run a route belongs to, if any. */
export function runOf(route: Route): string | null {
  return "run" in route ? route.run : null;
}

export function go(route: Route): void {
  location.hash = build(route);
}
