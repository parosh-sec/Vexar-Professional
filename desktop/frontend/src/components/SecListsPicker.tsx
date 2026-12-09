import { useEffect, useMemo, useState } from "react";
import { api, IntruderPayloadMeta, WordlistFileInfo } from "../lib/api";
import { notify } from "../lib/toast";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import Tooltip from "./Tooltip";

const SECLISTS_DIR_KEY = "vexar.seclists.dir";

const CATEGORY_FILTERS: { id: string; label: string }[] = [
  { id: "", label: "All" },
  { id: "Discovery/Web-Content", label: "Web Content" },
  { id: "apis", label: "APIs" },
  { id: "Fuzzing", label: "Fuzzing" },
  { id: "vulns", label: "XSS / SQLi / LFI" },
  { id: "Passwords", label: "Passwords" },
  { id: "Usernames", label: "Usernames" },
];

interface SecListsPickerProps {
  mode: "file-path" | "load-lines";
  defaultFilter?: string;
  onSelectPath?: (path: string, info: WordlistFileInfo) => void;
  onLoadLines?: (lines: string[], label: string) => void;
  onSelectBuiltinDiscoveryPreset?: (presetKey: string, lines: string[]) => void;
  onClose?: () => void;
}

function initialCategoryFromDefault(defaultFilter: string): string {
  const f = defaultFilter.trim().toLowerCase();
  if (f === "discovery") return "Discovery/Web-Content";
  if (f === "fuzzing") return "Fuzzing";
  if (f === "passwords") return "Passwords";
  if (f === "usernames") return "Usernames";
  return "";
}

export default function SecListsPicker({
  mode,
  defaultFilter = "",
  onSelectPath,
  onLoadLines,
  onSelectBuiltinDiscoveryPreset,
  onClose,
}: SecListsPickerProps) {
  const [sourceTab, setSourceTab] = useState<"builtin" | "local">("builtin");
  const [builtinDiscovery, setBuiltinDiscovery] = useState<Record<string, string[]>>({});
  const [builtinIntruder, setBuiltinIntruder] = useState<Record<string, string[]>>({});
  const [intruderCatalog, setIntruderCatalog] = useState<IntruderPayloadMeta[]>([]);
  const [builtinCategory, setBuiltinCategory] = useState<string>("All");
  const [builtinSubcategory, setBuiltinSubcategory] = useState<string>("All");
  const [selectedBuiltin, setSelectedBuiltin] = useState<{ kind: "discovery" | "intruder"; key: string } | null>(null);

  const [folders, setFolders] = useState<string[]>([]);
  const [root, setRoot] = useState<string>(() => {
    try {
      return localStorage.getItem(SECLISTS_DIR_KEY) || "";
    } catch {
      return "";
    }
  });
  const [category, setCategory] = useState<string>(() => initialCategoryFromDefault(defaultFilter));
  const [query, setQuery] = useState("");
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [files, setFiles] = useState<WordlistFileInfo[]>([]);
  const [totalMatched, setTotalMatched] = useState(0);
  const [totalIndexed, setTotalIndexed] = useState(0);
  const [loading, setLoading] = useState(false);
  const [busyPath, setBusyPath] = useState("");
  const [selectedFile, setSelectedFile] = useState<WordlistFileInfo | null>(null);
  const [filePreview, setFilePreview] = useState<string[]>([]);
  const [previewLoading, setPreviewLoading] = useState(false);

  useEffect(() => {
    api.getDiscoveryPresets().then(setBuiltinDiscovery).catch(() => {});
    api.getIntruderWordlistPresets().then(setBuiltinIntruder).catch(() => {});
    api.getIntruderPayloadCatalog().then(setIntruderCatalog).catch(() => {});
    api.detectWordlistsFolders()
      .then((detected) => {
        setFolders(detected);
        if (!root && detected.length > 0) {
          setRoot(detected[0]);
          setSourceTab("local");
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!root) {
      setFiles([]);
      setTotalMatched(0);
      setTotalIndexed(0);
      return;
    }
    try {
      localStorage.setItem(SECLISTS_DIR_KEY, root);
    } catch {}
    let alive = true;
    const t = window.setTimeout(() => {
      setLoading(true);
      api.searchWordlists(root, category, query, refreshNonce > 0)
        .then((res) => {
          if (!alive) return;
          setFiles(res.items);
          setTotalMatched(res.totalMatched);
          setTotalIndexed(res.totalIndexed);
        })
        .catch(() => {
          if (!alive) return;
          setFiles([]);
          setTotalMatched(0);
        })
        .finally(() => {
          if (alive) setLoading(false);
        });
    }, 120);
    return () => {
      alive = false;
      window.clearTimeout(t);
    };
  }, [root, category, query, refreshNonce]);

  const catalogById = useMemo(() => {
    const map = new Map<string, IntruderPayloadMeta>();
    for (const m of intruderCatalog) map.set(m.id, m);
    return map;
  }, [intruderCatalog]);

  const builtinCategories = useMemo(() => {
    const cats = new Set<string>(["All"]);
    if (Object.keys(builtinDiscovery).length > 0) cats.add("Discovery / Content");
    for (const m of intruderCatalog) {
      if (m.category) cats.add(m.category);
    }
    return Array.from(cats);
  }, [builtinDiscovery, intruderCatalog]);

  const builtinSubcategories = useMemo(() => {
    const subs = new Set<string>(["All"]);
    for (const m of intruderCatalog) {
      if (builtinCategory !== "All" && m.category !== builtinCategory) continue;
      if (m.subcategory) subs.add(m.subcategory);
    }
    return Array.from(subs).map((s) => ({ value: s, label: s === "All" ? "All subcategories" : s }));
  }, [intruderCatalog, builtinCategory]);

  const builtinEntries = useMemo(() => {
    const out: { kind: "discovery" | "intruder"; key: string; label: string; group: string; cat: string; sub: string; safety?: string; lines: string[] }[] = [];
    for (const [key, lines] of Object.entries(builtinDiscovery)) {
      out.push({
        kind: "discovery",
        key,
        label: key.replace(/_/g, " "),
        group: "Discovery / Content",
        cat: "Discovery / Content",
        sub: "Content",
        lines,
      });
    }
    for (const [key, lines] of Object.entries(builtinIntruder)) {
      const meta = catalogById.get(key);
      const cat = meta?.category || "Fuzzing / Intruder";
      const sub = meta?.subcategory || meta?.vulnClass || "General";
      out.push({
        kind: "intruder",
        key,
        label: meta?.label || key.replace(/_/g, " "),
        group: `${cat} / ${sub}`,
        cat,
        sub,
        safety: meta?.safety,
        lines,
      });
    }
    const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return out
      .filter((e) => {
        if (builtinCategory !== "All" && e.cat !== builtinCategory) return false;
        if (builtinSubcategory !== "All" && e.sub !== builtinSubcategory) return false;
        if (!tokens.length) return true;
        const hay = `${e.key} ${e.label} ${e.group}`.toLowerCase();
        return tokens.every((tok) => hay.includes(tok));
      })
      .sort((a, b) => a.group.localeCompare(b.group) || a.label.localeCompare(b.label));
  }, [builtinDiscovery, builtinIntruder, catalogById, query, builtinCategory, builtinSubcategory]);

  const activeBuiltin = useMemo(
    () => builtinEntries.find((e) => selectedBuiltin && e.kind === selectedBuiltin.kind && e.key === selectedBuiltin.key) || builtinEntries[0] || null,
    [builtinEntries, selectedBuiltin]
  );

  const browseFolder = async () => {
    try {
      const picked = await api.chooseWordlistsFolder();
      if (picked) {
        setRoot(picked);
        setSourceTab("local");
        setFolders((prev) => (prev.includes(picked) ? prev : [picked, ...prev]));
      }
    } catch (e: any) {
      notify(String(e?.message ?? e), "error");
    }
  };

  const previewLocalFile = async (item: WordlistFileInfo) => {
    setSelectedFile(item);
    setPreviewLoading(true);
    try {
      const lines = await api.previewWordlistFile(item.path);
      setFilePreview(lines);
    } catch {
      setFilePreview([]);
    } finally {
      setPreviewLoading(false);
    }
  };

  const handleUseLocalFile = async (item: WordlistFileInfo) => {
    if (mode === "file-path") {
      onSelectPath?.(item.path, item);
      return;
    }
    setBusyPath(item.path);
    try {
      const lines = await api.loadWordlistFileLines(item.path, 50000);
      if (lines.length === 0) {
        notify(`${item.name} is empty.`, "warn");
        return;
      }
      onLoadLines?.(lines, item.relPath);
    } catch (e: any) {
      notify(`Failed to read ${item.name}: ${e?.message ?? e}`, "error");
    } finally {
      setBusyPath("");
    }
  };

  const handleUseBuiltin = (entry: (typeof builtinEntries)[number]) => {
    if (mode === "file-path" && entry.kind === "discovery" && onSelectBuiltinDiscoveryPreset) {
      onSelectBuiltinDiscoveryPreset(entry.key, entry.lines);
      return;
    }
    onLoadLines?.(entry.lines, `Built-in: ${entry.label}`);
  };

  return (
    <div className="seclists-picker">
      <div className="row wrap">
        <b>Wordlist &amp; SecLists Library</b>
        <div className="seg-control" role="tablist" aria-label="Wordlist sources">
          <button type="button" role="tab" aria-selected={sourceTab === "builtin"} className={sourceTab === "builtin" ? "active" : ""} onClick={() => setSourceTab("builtin")}>
            Built-in Packs ({builtinEntries.length})
          </button>
          <button type="button" role="tab" aria-selected={sourceTab === "local"} className={sourceTab === "local" ? "active" : ""} onClick={() => setSourceTab("local")}>
            Local SecLists{totalIndexed > 0 ? ` (${totalIndexed.toLocaleString()})` : ""}
          </button>
        </div>
        <div className="row grow g4" style={{ minWidth: 220 }}>
          <input
            className="mono grow"
            placeholder="Multi-word search (e.g. raft dir, api fuzz, sqli, admin)…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            style={{ minWidth: 160 }}
          />
          {query && (
            <button type="button" onClick={() => setQuery("")} title="Clear search" aria-label="Clear search">
              ×
            </button>
          )}
        </div>
        {onClose && (
          <button type="button" onClick={onClose} aria-label="Close SecLists browser">
            Close
          </button>
        )}
      </div>

      <div className="row wrap g5">
        {sourceTab === "builtin" ? (
          <>
            {builtinCategories.map((cat) => (
              <button
                key={cat}
                type="button"
                className={builtinCategory === cat ? "primary" : ""}
                onClick={() => {
                  setBuiltinCategory(cat);
                  setBuiltinSubcategory("All");
                }}
              >
                {cat}
              </button>
            ))}
            {builtinSubcategories.length > 2 && (
              <SelectMenu
                ariaLabel="Filter by subcategory"
                value={builtinSubcategory}
                options={builtinSubcategories}
                onChange={setBuiltinSubcategory}
                style={{ minWidth: 170 }}
              />
            )}
          </>
        ) : (
          CATEGORY_FILTERS.map((cat) => (
            <button
              key={cat.id || "all"}
              type="button"
              className={category === cat.id ? "primary" : ""}
              onClick={() => setCategory(cat.id)}
            >
              {cat.label}
            </button>
          ))
        )}
        <span className="grow" />
        {sourceTab === "local" && root && (
          <span className="dim mono fs11">
            {loading
              ? "Indexing…"
              : totalMatched > files.length
                ? `Top ${files.length} of ${totalMatched.toLocaleString()} matches (${totalIndexed.toLocaleString()} indexed)`
                : `${totalMatched.toLocaleString()} match${totalMatched === 1 ? "" : "es"} (${totalIndexed.toLocaleString()} indexed)`}
          </span>
        )}
      </div>

      {sourceTab === "builtin" ? (
        <div className="seclists-split">
          <div className="discovery-table-wrap" style={{ flex: "1 1 56%", maxHeight: 260 }}>
            <table className="race-table">
              <thead>
                <tr>
                  <th>Pack Name</th>
                  <th style={{ width: 145 }}>Category</th>
                  <th style={{ width: 70 }}>Entries</th>
                  <th style={{ width: 76 }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {builtinEntries.map((entry) => {
                  const isSel = activeBuiltin?.kind === entry.kind && activeBuiltin?.key === entry.key;
                  return (
                    <tr
                      key={`${entry.kind}-${entry.key}`}
                      className={isSel ? "sel" : undefined}
                      onClick={() => setSelectedBuiltin({ kind: entry.kind, key: entry.key })}
                    >
                      <td className="mono fw6">{entry.label}</td>
                      <td className="dim fs11">{entry.group}</td>
                      <td className="mono dim">{entry.lines.length}</td>
                      <td>
                        <button
                          type="button"
                          className="primary"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleUseBuiltin(entry);
                          }}
                        >
                          Use
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="seclists-preview">
            <div className="row row-bet mb6">
              <b className="fs115">{activeBuiltin ? `Preview: ${activeBuiltin.label}` : "Preview"}</b>
              {activeBuiltin && <span className="dim mono fs11">{activeBuiltin.lines.length} items</span>}
            </div>
            <pre className="mono seclists-preview-code">
              {activeBuiltin ? activeBuiltin.lines.slice(0, 60).join("\n") : "Select a pack to preview entries."}
            </pre>
          </div>
        </div>
      ) : (
        <>
          <div className="row wrap">
            {folders.length > 0 && (
              <SelectMenu
                ariaLabel="Wordlists root directory"
                value={root}
                onChange={setRoot}
                style={{ maxWidth: 320 }}
                options={Array.from(new Set(folders)).map((f) => ({ value: f, label: f }))}
              />
            )}
            <button type="button" onClick={browseFolder}>
              <Icon name="folder-open" size={13} />
              Browse SecLists Folder…
            </button>
            {root && (
              <Tooltip content="Re-scan SecLists directory on disk">
                <button
                  type="button"
                  onClick={() => setRefreshNonce((n) => n + 1)}
                >
                  <Icon name="history" size={13} />
                  Re-index
                </button>
              </Tooltip>
            )}
          </div>

          {!root ? (
            <div className="dim fs12" style={{ lineHeight: 1.5 }}>
              No local SecLists folder found in <span className="mono">/usr/share/seclists</span> or <span className="mono">~/SecLists</span>.
              Click <b>Browse SecLists Folder…</b> to open your local SecLists repository, or switch to <b>Built-in Packs</b>.
            </div>
          ) : loading && files.length === 0 ? (
            <div className="dim fs12">Indexing {root}…</div>
          ) : files.length === 0 ? (
            <div className="dim fs12">
              No matching wordlists in {category ? <span className="mono">{category}</span> : "this folder"}.
              {category && (
                <>
                  {" "}
                  <button type="button" onClick={() => setCategory("")}>Search All Categories</button>
                </>
              )}
            </div>
          ) : (
            <div className="seclists-split">
              <div className="discovery-table-wrap" style={{ flex: "1 1 58%", maxHeight: 260 }}>
                <table className="race-table">
                  <thead>
                    <tr>
                      <th>Wordlist File</th>
                      <th style={{ width: 150 }}>Category</th>
                      <th style={{ width: 66 }}>Size</th>
                      <th style={{ width: 76 }}>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {files.map((item) => (
                      <tr
                        key={item.path}
                        className={selectedFile?.path === item.path ? "sel" : undefined}
                        onClick={() => void previewLocalFile(item)}
                      >
                        <td className="mono wb-all" title={item.path}>{item.relPath}</td>
                        <td className="dim fs11">{item.category}</td>
                        <td className="mono dim">{item.sizeKb} KB</td>
                        <td>
                          <button
                            type="button"
                            className="primary"
                            disabled={busyPath === item.path}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleUseLocalFile(item);
                            }}
                          >
                            {busyPath === item.path ? "…" : mode === "file-path" ? "Use" : "Load"}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="seclists-preview">
                <div className="row row-bet mb6">
                  <b className="fs115">{selectedFile ? selectedFile.name : "File Preview"}</b>
                  {selectedFile && <span className="dim mono fs11">{selectedFile.sizeKb} KB</span>}
                </div>
                <pre className="mono seclists-preview-code">
                  {previewLoading
                    ? "Loading preview…"
                    : selectedFile
                      ? filePreview.join("\n") || "(empty file)"
                      : "Click a file row to preview its entries before loading."}
                </pre>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
