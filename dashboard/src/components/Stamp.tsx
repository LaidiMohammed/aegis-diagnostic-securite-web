import type { Verdict } from "@/lib/demo-data";

const LABEL: Record<Verdict, string> = {
  confirme: "Confirmé",
  incertain: "Incertain",
  faux_positif: "Faux positif",
};

export default function Stamp({ verdict }: { verdict: Verdict }) {
  return (
    <span className={`stamp stamp-${verdict}`} role="status">
      {LABEL[verdict]}
    </span>
  );
}
