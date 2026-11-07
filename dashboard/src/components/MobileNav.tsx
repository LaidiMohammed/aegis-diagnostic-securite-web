"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const NAV = [
  { href: "/", label: "Vue d'ensemble" },
  { href: "/nouveau-scan", label: "Nouveau scan" },
  { href: "/resultats", label: "Résultats" },
  { href: "/veille", label: "Veille CVE" },
  { href: "/rapport", label: "Rapport" },
];

export default function MobileNav() {
  const pathname = usePathname();
  if (pathname === "/login") return null;
  return (
    <div className="md:hidden sticky top-0 z-40 bg-paper/95 backdrop-blur border-b border-line">
      <div className="flex items-baseline justify-between px-4 pt-3 pb-1">
        <Link href="/" className="font-display text-[22px] font-black tracking-tight">
          AEGIS<span className="text-accent">.</span>
        </Link>
        <span className="font-mono text-[8px] uppercase tracking-[0.2em] text-faint">PFE 2026</span>
      </div>
      <nav className="flex gap-1 overflow-x-auto px-3 pb-2" aria-label="Navigation principale">
        {NAV.map((item) => {
          const active = pathname === item.href;
          return (
            <Link
              key={item.href}
              href={item.href}
              aria-current={active ? "page" : undefined}
              className={`whitespace-nowrap font-mono text-[10px] uppercase tracking-[0.14em] px-3 py-2 rounded-sm border ${
                active ? "border-transparent bg-[#ece9de] text-[#12100e]" : "border-line text-muted"
              }`}
            >
              {item.label}
            </Link>
          );
        })}
      </nav>
    </div>
  );
}
