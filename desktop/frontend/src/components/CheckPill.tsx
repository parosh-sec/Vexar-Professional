import type { ReactNode } from "react";
import ToggleSwitch from "./ToggleSwitch";

interface Props {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  title?: string;
  className?: string;
  disabled?: boolean;
  toggle?: boolean;
}

export default function CheckPill({ checked, onChange, label, title, className = "", disabled, toggle }: Props) {
  return (
    <label className={`check-pill${checked ? " checked" : ""}${className ? " " + className : ""}`} title={title}>
      {toggle ? (
        <ToggleSwitch checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      ) : (
        <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      )}
      <span>{label}</span>
    </label>
  );
}
