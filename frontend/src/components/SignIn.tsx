import { useState, type FormEvent } from "react";
import { riffleApi } from "../api";
import { Logo } from "./Logo";
import { PRIMARY_BUTTON } from "./ui";

/** Asks for an API key and exchanges it for a session. The key is never stored in the browser. */
export function SignIn({ onSignedIn }: { onSignedIn: () => void }) {
  const [key, setKey] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (key.trim() === "") {
      setError("Enter an API key.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await riffleApi.signIn(key);
      onSignedIn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed.");
      setBusy(false);
    }
  };

  return (
    <main className="grid min-h-screen bg-surface lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <section className="flex flex-col justify-between gap-10 bg-deep px-6 py-8 text-on-deep sm:px-10 lg:py-12">
        <Logo onDark className="h-8 self-start" />
        <div className="max-w-md">
          <p className="text-2xl font-semibold leading-snug tracking-tight sm:text-3xl">Know what sensitive data you hold, and who can reach it.</p>
          <p className="mt-4 text-sm text-on-deep-2">Riffle reads your storage without changing it. Results stay on this server, and it sends no telemetry.</p>
        </div>
      </section>
      <form onSubmit={(event) => void submit(event)} className="w-full max-w-md px-6 py-10 sm:px-10 lg:place-self-center">
        <h1 className="text-xl font-semibold text-ink">Sign in</h1>
        <p className="mt-1 text-sm text-ink-2">
          Use an operator key to manage Riffle, or an auditor key to view results.
        </p>
        <label htmlFor="api-key" className="mt-5 block text-sm font-medium text-ink">
          API key
        </label>
        <input
          id="api-key"
          type="password"
          autoComplete="current-password"
          autoFocus
          value={key}
          onChange={(event) => setKey(event.target.value)}
          aria-invalid={error !== null}
          aria-describedby={error ? "sign-in-error" : undefined}
          className="mt-1.5 h-9 w-full rounded-md border border-rule-strong px-3 text-sm text-ink"
        />
        {error && (
          <p id="sign-in-error" role="alert" className="mt-2 text-sm text-danger">
            {error}
          </p>
        )}
        <button
          type="submit"
          disabled={busy}
          className={`${PRIMARY_BUTTON} mt-5 w-full`}
        >
          {busy ? "Signing in" : "Sign in"}
        </button>
      </form>
    </main>
  );
}
