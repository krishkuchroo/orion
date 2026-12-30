import { useEffect, useRef, useState } from "react";
import { location } from "../lib/format";
import type { FlowStep } from "../lib/types";
import { roleLabel } from "./PathSteps";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Cy = any;

const css = (name: string) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const cut = (text: string, n: number) => (text.length > n ? `${text.slice(0, n - 1)}…` : text);

/**
 * A flow drawn as cards joined by arrows: role, file:line and one line of code on each card.
 * The graph library loads here, the first time a flow is drawn, and nowhere else.
 */
export function FlowGraph({ steps }: { steps: FlowStep[] }) {
  const box = useRef<HTMLDivElement>(null);
  const cy = useRef<Cy>(null);
  const [failed, setFailed] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setFailed(null);
    Promise.all([import("cytoscape"), import("cytoscape-dagre")])
      .then(([cytoscape, dagre]) => {
        if (!live || !box.current) return;
        const make = cytoscape.default;
        try {
          make.use(dagre.default);
        } catch {
          /* registered already */
        }
        const nodes = steps.map((s) => ({
          data: {
            id: `n${s.i}`,
            role: s.role,
            label: [roleLabel(s.role).toUpperCase(), cut(location(s) ?? "location not recorded", 44), cut((s.code ?? "").replace(/\s+/g, " "), 38)].join("\n"),
          },
        }));
        const edges = steps.slice(1).map((s, k) => ({ data: { id: `e${k}`, source: `n${steps[k].i}`, target: `n${s.i}` } }));
        cy.current?.destroy();
        cy.current = make({
          container: box.current,
          elements: [...nodes, ...edges],
          layout: { name: "dagre", rankDir: "TB", nodeSep: 40, rankSep: 46 } as never,
          minZoom: 0.3,
          maxZoom: 2,
          wheelSensitivity: 0.2,
          style: [
            {
              selector: "node",
              style: {
                shape: "round-rectangle",
                width: 400,
                height: 100,
                "background-color": css("--surface"),
                "border-width": 2,
                "border-color": css("--border-strong"),
                label: "data(label)",
                color: css("--ink"),
                "font-family": css("--mono") || "monospace",
                "font-size": 15,
                "text-wrap": "wrap",
                "text-valign": "center",
                "text-halign": "center",
                "text-max-width": "380px",
                "line-height": 1.5,
              },
            },
            { selector: 'node[role = "source"], node[role = "sink"]', style: { "border-color": css("--confirm") } },
            { selector: 'node[role = "sanitizer"]', style: { "border-color": css("--ok") } },
            {
              selector: "edge",
              style: { width: 2, "line-color": css("--border-strong"), "target-arrow-color": css("--border-strong"), "target-arrow-shape": "triangle", "curve-style": "bezier" },
            },
          ],
        });
        cy.current.fit(undefined, 24);
        if (cy.current.zoom() > 1) {
          cy.current.zoom(1);
          cy.current.center();
        }
      })
      .catch((e) => live && setFailed(String(e)));
    return () => {
      live = false;
      cy.current?.destroy();
      cy.current = null;
    };
  }, [steps]);

  const zoom = (by: number) => {
    const c = cy.current;
    if (c) c.zoom({ level: c.zoom() * by, renderedPosition: { x: c.width() / 2, y: c.height() / 2 } });
  };

  return (
    <div>
      <div className="toolbar">
        <span className="muted small">Drag to move. The same path is listed in words below.</span>
        <div className="group">
          <button type="button" className="btn small" onClick={() => zoom(1.25)}>
            Zoom in
          </button>
          <button type="button" className="btn small" onClick={() => zoom(0.8)}>
            Zoom out
          </button>
          <button type="button" className="btn small" onClick={() => cy.current?.fit(undefined, 24)}>
            Fit
          </button>
        </div>
      </div>
      {failed ? (
        <p className="muted" style={{ padding: 24 }}>
          The drawing could not be made ({failed}). The path is listed below.
        </p>
      ) : (
        <div ref={box} className="flow-canvas" role="img" aria-label={`Flow of ${steps.length} steps, drawn as cards joined by arrows`} />
      )}
      <div className="legend" aria-label="Legend">
        <span>
          <i className="end" />
          Source or sink
        </span>
        <span>
          <i className="clean" />
          Sanitizer
        </span>
        <span>
          <i />
          Step on the way
        </span>
      </div>
    </div>
  );
}
