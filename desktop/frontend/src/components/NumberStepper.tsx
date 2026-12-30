import type { CSSProperties } from "react";

interface Props {
  value: number;
  onChange: (value: number) => void;
  min?: number;
  max?: number;
  step?: number;
  ariaLabel?: string;
  title?: string;
  disabled?: boolean;
  className?: string;
  style?: CSSProperties;
}

/**
 * Unified increment/decrement numeric input replacing native OS spin arrows.
 */
export default function NumberStepper({
  value,
  onChange,
  min = Number.MIN_SAFE_INTEGER,
  max = Number.MAX_SAFE_INTEGER,
  step = 1,
  ariaLabel,
  title,
  disabled,
  className = "",
  style,
}: Props) {
  const safeVal = Number.isFinite(value) ? value : 0;
  const clamp = (n: number) => Math.round(Math.max(min, Math.min(max, n)) * 100) / 100;

  return (
    <div className={`num-stepper ${className}`} title={title} style={style}>
      <button
        type="button"
        className="num-stepper-btn"
        aria-label={ariaLabel ? `Decrease ${ariaLabel}` : "Decrease value"}
        disabled={disabled || safeVal <= min}
        onClick={() => onChange(clamp(safeVal - step))}
      >
        −
      </button>
      <input
        type="number"
        aria-label={ariaLabel}
        min={min === Number.MIN_SAFE_INTEGER ? undefined : min}
        max={max === Number.MAX_SAFE_INTEGER ? undefined : max}
        step={step}
        disabled={disabled}
        value={safeVal}
        onChange={(e) => {
          const parsed = Number(e.target.value);
          if (Number.isFinite(parsed)) onChange(clamp(parsed));
        }}
      />
      <button
        type="button"
        className="num-stepper-btn"
        aria-label={ariaLabel ? `Increase ${ariaLabel}` : "Increase value"}
        disabled={disabled || safeVal >= max}
        onClick={() => onChange(clamp(safeVal + step))}
      >
        +
      </button>
    </div>
  );
}
