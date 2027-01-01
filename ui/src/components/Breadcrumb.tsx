/** Where you are in the repo: each part above the current one is a button that goes back up to it. */
export function Breadcrumb({ root, path, onGo }: { root: string; path: string; onGo: (path: string) => void }) {
  const parts = path.split("/").filter(Boolean);
  return (
    <nav className="crumbs" aria-label="Where you are">
      {parts.length === 0 ? (
        <span className="here" aria-current="page">
          {root}
        </span>
      ) : (
        <button type="button" onClick={() => onGo("")}>
          {root}
        </button>
      )}
      {parts.map((part, i) => {
        const upTo = parts.slice(0, i + 1).join("/");
        const last = i === parts.length - 1;
        return (
          <span key={upTo} style={{ display: "contents" }}>
            <span className="sep" aria-hidden="true">
              /
            </span>
            {last ? (
              <span className="here" aria-current="page">
                {part}
              </span>
            ) : (
              <button type="button" onClick={() => onGo(upTo)}>
                {part}
              </button>
            )}
          </span>
        );
      })}
    </nav>
  );
}
