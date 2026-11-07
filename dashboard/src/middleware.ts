import { NextRequest, NextResponse } from "next/server";

// Verrou d'accès minimal pour le PFE privé.
// Actif uniquement si AEGIS_PASSPHRASE est définie côté Vercel/serveur.
// Sans la variable (dev local), le site n'est pas verrouillé.
export function middleware(req: NextRequest) {
  const passphrase = process.env.AEGIS_PASSPHRASE;
  if (!passphrase) return NextResponse.next();

  const { pathname } = req.nextUrl;
  if (
    pathname.startsWith("/login") ||
    pathname.startsWith("/api/gate") ||
    pathname === "/icon.svg"
  ) {
    return NextResponse.next();
  }

  const token = req.cookies.get("aegis_gate")?.value;
  if (token === passphrase) return NextResponse.next();

  const url = req.nextUrl.clone();
  url.pathname = "/login";
  url.search = `?next=${encodeURIComponent(pathname)}`;
  return NextResponse.redirect(url);
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
