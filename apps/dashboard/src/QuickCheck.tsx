import React, { useState } from "react";
import { ScanLine, ArrowLeft } from "lucide-react";
import { quickCheck } from "../../shared/quick";

export function QuickCheck({ back }: { back: () => void }) {
  const [result, setResult] = useState<ReturnType<typeof quickCheck>>();
  const [error, setError] = useState("");
  return (
    <form
      className="panel quick"
      autoComplete="off"
      onSubmit={(e) => {
        e.preventDefault();
        const field = e.currentTarget.querySelector("input")!;
        try {
          setResult(quickCheck(field.value));
          field.value = "";
          setError("");
        } catch (err) {
          setResult(undefined);
          setError(err instanceof Error ? err.message : "Invalid URL");
        }
      }}
    >
      <h2>Private URL check</h2>
      <p>
        Runs in this browser. No page visit, server request or saved assessment.
      </p>
      <label>
        Website address
        <input
          type="text"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          required
          maxLength={4096}
          placeholder="https://example.org"
          onChange={() => {
            setError("");
            setResult(undefined);
          }}
        />
      </label>
      <button className="primary">
        <ScanLine />
        Check URL
      </button>
      {error && <p role="alert">{error}</p>}
      <div aria-live="polite">
        {result && (
          <>
            <h3>{result.target}</h3>
            <div className="spread">
              <strong>Observed risk</strong>
              <span className={"badge " + result.severity}>
                {result.score}/100 · {result.severity}
              </span>
            </div>
            {result.pathAdvisory && (
              <p role="alert">
                <strong>Check the destination above.</strong> A familiar domain
                appears in the path. The link goes to a different host. This
                notice does not affect the score.
              </p>
            )}
            {result.reasons.length ? (
              result.reasons.map((r) => (
                <div className="line" key={r.text}>
                  {r.text}
                  <strong>+{r.points}</strong>
                </div>
              ))
            ) : (
              <p>No scored indicators matched.</p>
            )}
            <p>
              Limited to URL structure. Domain similarity, reputation, DNS and
              certificates were not checked. A low score cannot guarantee
              safety.
            </p>
          </>
        )}
      </div>
      <button type="button" className="link" onClick={back}>
        <ArrowLeft />
        Back to sign in
      </button>
    </form>
  );
}
