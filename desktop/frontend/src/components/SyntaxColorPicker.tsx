import { useState, useSyncExternalStore } from "react";
import { applyEditorSettings, EditorSettings, resolveThemeTokenHex, SyntaxRole, SYNTAX_ROLES } from "../lib/editorSettings";
import { currentColorMode, subscribeAppearance } from "../lib/theme";
import SelectMenu from "./SelectMenu";

const roles = Object.entries(SYNTAX_ROLES).map(([value, label]) => ({ value, label }));

export default function SyntaxColorPicker({ editor }: { editor: EditorSettings }) {
  const [role, setRole] = useState<SyntaxRole>("header-key");
  const mode = useSyncExternalStore(subscribeAppearance, currentColorMode);
  const themeColor = useSyncExternalStore(subscribeAppearance, () => resolveThemeTokenHex(role));
  const custom = editor.colors[mode];
  const color = custom[role] ?? themeColor;

  function update(color?: string) {
    const next = { ...custom };
    if (color) next[role] = color;
    else delete next[role];
    applyEditorSettings({ ...editor, colors: { ...editor.colors, [mode]: next } });
  }

  return (
    <div className="syntax-color-control">
      <label className="field">Syntax element
        <SelectMenu ariaLabel="Syntax element" value={role} options={roles}
          onChange={(value) => setRole(value as SyntaxRole)} />
      </label>
      <label className="field">{mode === "light" ? "Light" : "Dark"} mode color
        <span className="syntax-color-swatch-row">
          <input type="color" aria-label={`${SYNTAX_ROLES[role]} color`} value={color}
            onChange={(event) => update(event.target.value)} />
          <span className="syntax-color-hex">{color.toUpperCase()}</span>
        </span>
      </label>
      <button type="button" className="syntax-color-reset-btn" disabled={!custom[role]} onClick={() => update()}>Use theme color</button>
    </div>
  );
}
