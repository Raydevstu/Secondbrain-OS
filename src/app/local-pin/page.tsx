// Native form login page so local PIN unlock does not depend on client-side JS.
import Link from "next/link";

interface LocalPinPageProps { searchParams: Promise<Record<string, string | string[] | undefined>> }

const LocalPinPage = async ({ searchParams }: LocalPinPageProps) => {
  const params = await searchParams;
  const message = params.invalid ? "Incorrect PIN. Try again." : params.disabled ? "Local PIN login is not enabled." : params.limited ? "Too many attempts. Try again in 15 minutes." : null;
  return (
    <main className="brain-workspace flex min-h-screen items-center justify-center p-4">
      <section className="w-full max-w-md rounded-2xl border border-primary/25 bg-card/70 p-6 shadow-2xl shadow-primary/10 backdrop-blur">
        <p className="text-sm font-bold tracking-tight text-foreground">PROJECT BRAIN OS</p>
        <h1 className="mt-5 text-base font-bold text-foreground">Use local PIN</h1>
        <p className="mt-1 text-xs leading-relaxed text-muted-foreground">Quick unlock for this trusted local installation. This is not a device passkey.</p>
        {message && <p className="mt-4 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">{message}</p>}
        <form action="/api/auth/pin" method="post" className="mt-4 space-y-3">
          <label className="block"><span className="mb-1 block text-[11px] font-medium text-muted-foreground">Local PIN</span><input name="pin" type="password" inputMode="numeric" pattern="[0-9]*" required autoComplete="one-time-code" className="w-full rounded-lg border border-input bg-background/70 px-3 py-2 text-xs text-foreground focus:border-primary focus:outline-none" /></label>
          <button type="submit" className="flex w-full items-center justify-center rounded-lg bg-primary px-3 py-2.5 text-xs font-semibold text-primary-foreground shadow-lg shadow-primary/25 transition-colors hover:bg-primary-400">Unlock workspace</button>
        </form>
        <Link href="/" className="mt-3 block text-center text-[11px] text-muted-foreground transition-colors hover:text-foreground">Back to sign in</Link>
      </section>
    </main>
  );
};

export default LocalPinPage;
