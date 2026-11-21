import type { ReactNode } from "react";
import Icon, { IconName } from "./Icon";

interface Props {
  icon?: IconName;
  title?: string;
  children?: ReactNode;
}

/** A consistent empty state with an icon, title and optional hint/actions. */
export default function EmptyState({ icon = "info", title, children }: Props) {
  return (
    <div className="empty-state">
      <Icon name={icon} size={30} />
      {title && <b>{title}</b>}
      {children && <div className="hint">{children}</div>}
    </div>
  );
}
