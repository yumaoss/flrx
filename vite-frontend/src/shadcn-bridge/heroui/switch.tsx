import * as React from "react";

import { Switch as BaseSwitch } from "@/components/ui/switch";
import { cn } from "@/lib/utils";

export interface SwitchProps
  extends Omit<
    React.ComponentProps<typeof BaseSwitch>,
    "checked" | "onCheckedChange"
  > {
  classNames?: Record<string, string>;
  color?: string;
  isDisabled?: boolean;
  isSelected?: boolean;
  onValueChange?: (value: boolean) => void;
  size?: string;
}

export function Switch({
  children,
  className,
  isDisabled,
  isSelected,
  onValueChange,
  ...props
}: SwitchProps) {
  const control = (
    <BaseSwitch
      checked={Boolean(isSelected)}
      className={cn(children === undefined || children === null || children === false ? className : undefined)}
      disabled={isDisabled}
      onCheckedChange={onValueChange}
      {...props}
    />
  );

  if (children === undefined || children === null || children === false) {
    return control;
  }

  return (
    <label
      className={cn(
        "inline-flex items-center gap-2 cursor-pointer",
        isDisabled && "opacity-60 cursor-not-allowed",
        className,
      )}
    >
      {control}
      <span className="text-sm">{children}</span>
    </label>
  );
}
