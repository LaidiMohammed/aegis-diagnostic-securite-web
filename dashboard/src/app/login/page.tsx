import { Suspense } from "react";

export default function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string; error?: string }>;
}) {
  return (
    <Suspense fallback={<div className="min-h-screen bg-paper" />}>
      <LoginInner searchParams={searchParams} />
    </Suspense>
  );
}

async function LoginInner({
  searchParams,
}: {
  searchParams: Promise<{ next?: string; error?: string }>;
}) {
  const { next = "/", error } = await searchParams;

  return (
    <div className="min-h-screen flex flex-col items-center justify-center px-6 bg-paper">
      <p className="font-mono text-[10px] uppercase tracking-[0.28em] text-faint">Accès restreint — PFE privé</p>
      <h1 className="mt-4 font-display text-[64px] font-black tracking-tight leading-none text-ink">
        AEGIS<span className="text-accent">.</span>
      </h1>
      <p className="mt-3 font-mono text-[10px] text-faint uppercase tracking-[0.2em]">
        Diagnostic de sécurité web · 2026
      </p>

      <form method="post" action="/api/gate" className="mt-10 w-full max-w-sm border border-line rounded-sm bg-surface p-6">
        <label htmlFor="passphrase" className="font-mono text-[9px] uppercase tracking-[0.22em] text-faint">
          Phrase d&apos;accès
        </label>
        <input
          id="passphrase"
          name="passphrase"
          type="password"
          required
          autoFocus
          autoComplete="off"
          spellCheck={false}
          className="mt-2 w-full border border-line rounded-sm bg-paper px-3 py-3 font-mono text-[13px] outline-none focus:border-line-strong"
          placeholder="••••••••••"
        />
        <input type="hidden" name="next" value={next} />
        {error && (
          <p role="alert" className="mt-2 font-mono text-[10px] text-danger">
            Phrase incorrecte.
          </p>
        )}
        <button
          type="submit"
          className="mt-4 w-full bg-[#e4572e] text-[#12100e] font-bold text-[13px] rounded-sm px-6 py-3 hover:bg-accent-deep transition-colors min-h-11"
        >
          Entrer
        </button>
      </form>

      <p className="mt-6 font-mono text-[9px] text-faint">Accès jury uniquement — demande au responsable du PFE.</p>
    </div>
  );
}
