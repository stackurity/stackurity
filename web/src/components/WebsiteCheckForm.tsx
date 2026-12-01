import { useState, type FormEvent } from "react";
import { ApiError, siteChecks } from "../api";
import { ErrorBox } from "./ui";

/** What a check does, in one sentence, wherever the form is shown. */
export const WEBSITE_CHECK_WHAT =
  "One visit, like a browser: the page and the scripts it loads, one TLS handshake and the domain's email records. Nothing is scanned or probed.";

/**
 * The address box and Check button (docs/website-check.md). One component
 * for the Website check page and the Dashboard, so both look and behave the
 * same. onDone gets the new check's id.
 */
export function WebsiteCheckForm({ id, onDone }: { id: string; onDone: (checkId: number) => void }) {
  const [url, setUrl] = useState("");
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const run = async (e: FormEvent) => {
    e.preventDefault();
    setRunning(true);
    setError(null);
    try {
      const res = await siteChecks.run(url.trim());
      onDone(res.id);
    } catch (err) {
      setError(err instanceof ApiError ? err : new ApiError(0, "error", String(err)));
    } finally {
      setRunning(false);
    }
  };

  return (
    <form className="form" onSubmit={run}>
      <div className="input-row">
        <label className="sr-only" htmlFor={id}>
          Website address
        </label>
        <input id={id} type="text" placeholder="example.com" maxLength={2048} value={url} onChange={(e) => setUrl(e.target.value)} required disabled={running} />
        <button className="btn btn-primary" type="submit" disabled={running || !url.trim()}>
          {running ? "Checking…" : "Check"}
        </button>
      </div>
      <ErrorBox error={error} title="The check did not run" />
    </form>
  );
}
