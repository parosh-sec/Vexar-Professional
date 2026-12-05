import type { InputHTMLAttributes } from "react";

type Props = Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "role" | "className">;

/** Wrap in a label, or supply an accessible name for a standalone switch. */
export default function ToggleSwitch(props: Props) {
  return <input {...props} type="checkbox" role="switch" className="toggle-switch" />;
}
