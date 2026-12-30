// Small line icons, drawn here so nothing is fetched. Decorative: the words beside them carry the meaning.
const PATHS: Record<string, string> = {
  alert: "M8 1.5 2.5 3.6v4.1c0 3.2 2.2 5.7 5.5 6.8 3.3-1.1 5.5-3.6 5.5-6.8V3.6L8 1.5Z M8 5.2v3.3 M8 10.6v.1",
  ruled: "M2 8a6 6 0 1 0 12 0A6 6 0 1 0 2 8 M3.8 12.2l8.4-8.4",
  unclear: "M2 8a6 6 0 1 0 12 0A6 6 0 1 0 2 8 M6.4 6.3a1.7 1.7 0 1 1 2.4 1.6c-.5.3-.8.6-.8 1.2 M8 11.3v.1",
  failed: "M8 2 1.8 13h12.4L8 2Z M8 6.5v3 M8 11.4v.1",
  check: "M2 8a6 6 0 1 0 12 0A6 6 0 1 0 2 8 M5.4 8.2l1.8 1.8 3.4-3.8",
  list: "M5.5 4h8 M5.5 8h8 M5.5 12h8 M2.5 4h.1 M2.5 8h.1 M2.5 12h.1",
  ask: "M2.5 3.5h11v7.5H7l-3 2.5V11H2.500V3.5Z",
  graph: "M1.800 8a1.700 1.700 0 1 0 3.400 0a1.700 1.700 0 1 0-3.400 0 M10.800 3.800a1.700 1.700 0 1 0 3.400 0a1.700 1.700 0 1 0-3.400 0 M10.800 12.200a1.700 1.700 0 1 0 3.400 0a1.700 1.700 0 1 0-3.400 0 M5 7.300l6-2.800 M5 8.700l6 2.800",
  review: "M2.400 3.800a1.600 1.600 0 1 0 3.200 0a1.600 1.600 0 1 0-3.200 0 M2.400 12.200a1.600 1.600 0 1 0 3.200 0a1.600 1.600 0 1 0-3.200 0 M10.400 12.200a1.600 1.600 0 1 0 3.200 0a1.600 1.600 0 1 0-3.200 0 M4 5.400v5.200 M12 10.600V7.500c0-1.600-1-2.600-2.600-2.600H8",
  gear: "M5.900 8a2.100 2.100 0 1 0 4.200 0a2.100 2.100 0 1 0-4.200 0 M8 1.800v1.700 M8 12.500v1.700 M1.800 8h1.700 M12.500 8h1.700 M3.600 3.600l1.200 1.200 M11.200 11.200l1.200 1.200 M12.400 3.600l-1.200 1.200 M4.800 11.200l-1.200 1.200",
  runs: "M2 8a6 6 0 1 0 12 0A6 6 0 1 0 2 8 M8 4.500V8l2.400 1.600",
  chev: "M6 3.500 10.500 8 6 12.500",
  left: "M10 3.500 5.500 8 10 12.500",
  file: "M4 1.800h5l3 3v9.400H4V1.800Z M9 1.800v3h3",
  folder: "M1.800 4h4.400l1.400 1.600h6.600v7.200H1.800V4Z",
  flow: "M1.500 4a1.500 1.500 0 1 0 3 0a1.500 1.500 0 1 0-3 0 M11.500 12a1.500 1.500 0 1 0 3 0a1.500 1.500 0 1 0-3 0 M4.500 4H9c1.400 0 2 .8 2 2v2c0 1.200.6 2 2 2",
  plus: "M8 3v10 M3 8h10",
  send: "M8 13V3 M3.500 7.500 8 3l4.500 4.500",
};

export type IconName = keyof typeof PATHS;

export function Icon({ name, size = 16 }: { name: string; size?: number }) {
  return (
    <svg className="ic" width={size} height={size} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={PATHS[name] ?? PATHS.file} />
    </svg>
  );
}

export const VERDICT_ICON: Record<string, string> = { CONFIRM: "alert", INCONCLUSIVE: "unclear", REJECT: "ruled", ERROR: "failed" };
