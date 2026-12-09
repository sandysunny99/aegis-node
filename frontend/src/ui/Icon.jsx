import {
  Archive, ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, BrainCircuit, Check, Circle, CircleAlert, CircleDashed, CircleHelp,
  FileText, FlaskConical, History, LayoutGrid, ListChecks, LoaderCircle, Menu, Minus, Moon, Network, PanelLeftClose, PanelLeftOpen,
  RefreshCw, RotateCcw, ScanLine, Search, ShieldAlert, ShieldCheck, ShieldHalf, ShieldMinus, ShieldQuestion,
  ShieldX, SlidersHorizontal, Sun, SunMoon, Table2, Upload, Wrench, X, ZoomIn, ZoomOut,
} from 'lucide-react';

// Only icons the UI actually uses are imported, so the bundle stays small.
const ICONS = {
  Archive, ArrowDown, ArrowRight, ArrowUp, ArrowUpDown, BrainCircuit, Check, Circle, CircleAlert, CircleDashed, CircleHelp,
  FileText, FlaskConical, History, LayoutGrid, ListChecks, LoaderCircle, Menu, Minus, Moon, Network, PanelLeftClose, PanelLeftOpen,
  RefreshCw, RotateCcw, ScanLine, Search, ShieldAlert, ShieldCheck, ShieldHalf, ShieldMinus, ShieldQuestion,
  ShieldX, SlidersHorizontal, Sun, SunMoon, Table2, Upload, Wrench, X, ZoomIn, ZoomOut,
};

/** Decorative by default: the text next to an icon always carries the meaning. */
export default function Icon({ name, size = 16, label, ...rest }) {
  const Component = ICONS[name] ?? CircleHelp;
  return (
    <Component
      size={size}
      strokeWidth={1.75}
      aria-hidden={label ? undefined : true}
      aria-label={label}
      role={label ? 'img' : undefined}
      focusable="false"
      {...rest}
    />
  );
}
