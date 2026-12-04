interface SortableThProps {
  label: string;
  active: boolean;
  sortDir: "asc" | "desc";
  onClick?: () => void;
  title?: string;
  alignRight?: boolean;
}

/**
 * Shared fixed-slot sortable column header across all VEXAR HTTP tables
 * (History, Site Map, Crawler, Content Discovery, Intruder, Scanner).
 */
export default function SortableTh({
  label,
  active,
  sortDir,
  onClick,
  title,
  alignRight = false,
}: SortableThProps) {
  return (
    <th
      scope="col"
      className={`${onClick ? "hist-th-sortable" : ""}${active ? " hist-th-sorted" : ""}`}
      style={alignRight ? { textAlign: "right" } : undefined}
      onClick={onClick}
      title={title || `Sort by ${label}`}
      aria-sort={active ? (sortDir === "asc" ? "ascending" : "descending") : "none"}
    >
      <span className="hist-th-inner">
        <span>{label}</span>
        <span className="hist-sort-arrow" aria-hidden="true">
          {active ? (sortDir === "asc" ? "▲" : "▼") : ""}
        </span>
      </span>
    </th>
  );
}
