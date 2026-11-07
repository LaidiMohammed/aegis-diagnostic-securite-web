import { NextResponse } from "next/server";

export async function POST(req: Request) {
  const passphrase = process.env.AEGIS_PASSPHRASE;
  const form = await req.formData();
  const submitted = String(form.get("passphrase") ?? "");
  const next = String(form.get("next") ?? "/") || "/";
  const safeNext = next.startsWith("/") ? next : "/";

  if (!passphrase || submitted === passphrase) {
    const url = new URL(safeNext, req.url);
    const res = NextResponse.redirect(url, 303);
    res.cookies.set("aegis_gate", passphrase ?? "", {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      maxAge: 60 * 60 * 12, // 12 h
    });
    return res;
  }

  const url = new URL("/login", req.url);
  url.search = `?error=1&next=${encodeURIComponent(safeNext)}`;
  return NextResponse.redirect(url, 303);
}
