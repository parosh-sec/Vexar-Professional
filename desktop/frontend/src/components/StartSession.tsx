import { useEffect, useState } from "react";
import Icon from "./Icon";

interface Props {
  defaultAddr: string;
  busy: boolean;
  onTemporary: (addr: string, startProxy: boolean) => void;
  onOpen: (addr: string, startProxy: boolean) => void;
}

export default function StartSession({ defaultAddr, busy, onTemporary, onOpen }: Props) {
  const [addr, setAddr] = useState(defaultAddr);
  const [startProxy, setStartProxy] = useState(false);
  useEffect(() => setAddr(defaultAddr), [defaultAddr]);

  return (
    <main className="start-session">
      <div className="start-session-card">
        <div className="start-session-brand"><span className="start-session-mark">V</span><span>VEXAR</span></div>
        <h1>Start a session</h1>
        <p className="dim">Choose a project and listener before opening the workspace.</p>

        <div className="start-session-options">
          <button className="start-session-option" disabled={busy} onClick={() => onTemporary(addr, startProxy)}>
            <Icon name="file" size={20} />
            <span><strong>Temporary session</strong><small>Work in memory. Save the project when you need it.</small></span>
            <Icon name="chevron-right" size={16} />
          </button>
          <button className="start-session-option" disabled={busy} onClick={() => onOpen(addr, startProxy)}>
            <Icon name="folder-open" size={20} />
            <span><strong>Open project</strong><small>Load a saved VEXAR project.</small></span>
            <Icon name="chevron-right" size={16} />
          </button>
        </div>

        <div className="start-session-network">
          <label htmlFor="start-listener">Proxy listener</label>
          <input id="start-listener" className="mono" value={addr}
            onChange={(e) => setAddr(e.target.value)} placeholder="127.0.0.1:8080" />
          <label className="start-session-check">
            <input type="checkbox" checked={startProxy} onChange={(e) => setStartProxy(e.target.checked)} />
            Start proxy when the session opens
          </label>
        </div>
        {busy && <div className="dim" role="status">Opening session…</div>}
      </div>
    </main>
  );
}
