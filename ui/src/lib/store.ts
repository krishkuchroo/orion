// What every screen shares: the run list, the running scan, the model, and the open run.
import { create } from "zustand";
import { api, ApiError } from "./api";
import type { ActiveScan, ModelState, RunDetail, RunRow } from "./types";

interface AppState {
  runs: RunRow[] | null;
  runsError: string | null;
  active: ActiveScan | null;
  model: ModelState | null;
  modelError: string | null;
  run: RunDetail | null;
  runId: string | null;
  runError: string | null;
  /** A question typed into the Ask box on another screen, waiting for the Ask screen to ask it. */
  pending: { run: string; text: string; finding?: number } | null;
  loadRuns: () => Promise<void>;
  loadModel: () => Promise<void>;
  loadRun: (id: string | null) => Promise<void>;
}

const message = (e: unknown) => (e instanceof ApiError ? e.detail : String(e));

export const useApp = create<AppState>((set, get) => ({
  runs: null,
  runsError: null,
  active: null,
  model: null,
  modelError: null,
  run: null,
  runId: null,
  runError: null,
  pending: null,

  async loadRuns() {
    try {
      const out = await api.runs();
      set({ runs: out.runs, active: out.active, runsError: null });
    } catch (e) {
      set({ runsError: message(e) });
    }
  },

  async loadModel() {
    try {
      set({ model: await api.model(), modelError: null });
    } catch (e) {
      set({ model: null, modelError: message(e) });
    }
  },

  async loadRun(id) {
    if (id === null) {
      set({ run: null, runId: null, runError: null });
      return;
    }
    if (get().runId !== id) set({ run: null, runId: id, runError: null });
    try {
      const run = await api.run(id);
      if (get().runId === id) set({ run, runError: null });
    } catch (e) {
      if (get().runId === id) set({ run: null, runError: message(e) });
    }
  },
}));
