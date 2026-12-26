import { useEffect, useState } from "react";
import type { BrowserSession } from "./types";
import { t } from "./i18n";

const dismissedKey = "orbit.dismissed-verification.v1";

export function BrowserNotice({
  session,
  cancel,
  submit,
  openOnPs4,
  openQueue,
  consoleBrowser = false,
  autoSubmitError = "",
  hidden,
}: {
  session: BrowserSession | null;
  cancel: (id: string) => Promise<void>;
  submit?: (id: string, url: string, streamInstall: boolean) => Promise<void>;
  openOnPs4?: (id: string) => Promise<void>;
  openQueue: (id?: string) => void;
  consoleBrowser?: boolean;
  autoSubmitError?: string;
  hidden: boolean;
}) {
  const [dismissed, setDismissed] = useState(() => {
    try {
      return localStorage.getItem(dismissedKey) || "";
    } catch {
      return "";
    }
  });
  const [pending, setPending] = useState(false);
  const [linkUrl, setLinkUrl] = useState("");
  const [streamInstall, setStreamInstall] = useState(true);
  const [copiedBookmarklet, setCopiedBookmarklet] = useState(false);
  const [error, setError] = useState<{ id: string; message: string } | null>(
    null,
  );
  useEffect(() => {
    setLinkUrl("");
    setStreamInstall(true);
    setError(null);
  }, [session?.id]);
  if (!session?.id || session.accountPage || hidden || (!session.active && dismissed === session.id))
    return null;
  function dismiss(id: string) {
    setDismissed(id);
    try {
      // The backend retains its last result. Remember this specific result
      // across reloads without hiding a new or still-active verification.
      localStorage.setItem(dismissedKey, id);
    } catch {
      /* Dismissal still works for this view if browser storage is unavailable. */
    }
  }
  const heading =
    session.state === "queued"
      ? t("Added to Downloads")
      : session.state === "failed"
        ? t("Verification couldn't finish")
        : session.state === "cancelled"
          ? t("Verification cancelled")
          : session.state === "validating"
            ? t("Checking your file")
            : session.state === "waiting-link"
              ? t("Complete verification")
            : t("Provider verification");
  const canPhoneSubmit =
    session.active &&
    !consoleBrowser &&
    !!session.providerPageUrl &&
    !!submit &&
    session.state !== "validating" &&
    session.state !== "cancelled";
  const bookmarkletCode =
    typeof window !== "undefined"
      ? `javascript:(()=>{const l=[...document.querySelectorAll('a[href]')].map(a=>a.href).find(u=>/\\.r2\\.cloudflarestorage\\.com\\/.*response-content-disposition=|\\.s3\\.bhs\\.io\\.cloud\\.ovh\\.net\\/.*response-content-disposition=|vikingfile\\.com\\/(?:d|download)\\/|vik1ngf1le\\.online\\/d\\/|akirabox\\.(?:com|to)\\/download\\/|\\/\\/a-[^/]+\\.1fichier\\.com\\/|tunnel5\\.dlproxy\\.uk\\//i.test(u));if(l)location.href=${JSON.stringify(window.location.origin)}+'/?submitUrl='+encodeURIComponent(l);else alert('No download link ready yet — finish verification first.');})()`
      : "";
  async function copyBookmarklet() {
    if (!bookmarkletCode) return;
    try {
      await navigator.clipboard.writeText(bookmarkletCode);
      setCopiedBookmarklet(true);
      window.setTimeout(() => setCopiedBookmarklet(false), 2500);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = bookmarkletCode;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        setCopiedBookmarklet(true);
        window.setTimeout(() => setCopiedBookmarklet(false), 2500);
      } finally {
        document.body.removeChild(ta);
      }
    }
  }
  return (
    <aside
      className="update-notice provider-browser-notice"
      aria-label={t("Provider verification")}
    >
      <div role="status" style={{ flex: 1, minWidth: 0 }}>
        <strong>
          {heading}
          {session.title ? ` · ${session.title}` : ""}
        </strong>
        <p>{t(session.message)}</p>
        {canPhoneSubmit && (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.55rem", marginTop: "0.6rem" }}>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", alignItems: "center" }}>
              <a
                className="button primary"
                href={`${session.providerPageUrl}#orbit`}
                target="_blank"
                rel="noopener noreferrer"
                style={{ textDecoration: "none" }}
              >
                {t("1. Open provider page")}
              </a>
              <span className="fine" style={{ opacity: 0.85 }}>
                {t("Solve verification in your browser (~2s), copy the Download button link, then paste it below.")}
              </span>
            </div>
            <form
              style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", alignItems: "center" }}
              onSubmit={async (e) => {
                e.preventDefault();
                if (!submit || !linkUrl.trim()) return;
                setPending(true);
                setError(null);
                try {
                  await submit(session.id, linkUrl.trim(), !!session.streamSupported && streamInstall);
                } catch (err) {
                  setError({ id: session.id, message: (err as Error).message });
                } finally {
                  setPending(false);
                }
              }}
            >
              <input
                type="url"
                value={linkUrl}
                onChange={(e) => setLinkUrl(e.target.value)}
                placeholder={t("2. Paste direct download link here")}
                disabled={pending}
                style={{
                  flex: "1 1 260px",
                  minWidth: "200px",
                  padding: "0.5rem 0.7rem",
                  borderRadius: "8px",
                  border: "1px solid rgba(255,255,255,0.22)",
                  background: "rgba(0,0,0,0.28)",
                  color: "inherit",
                }}
              />
              <button
                type="submit"
                className="primary"
                disabled={pending || !linkUrl.trim()}
              >
                {pending ? t("Sending…") : t("Send to PS4")}
              </button>
            </form>
            {session.streamSupported && (
              <label style={{ display: "inline-flex", alignItems: "center", gap: "0.45rem", fontSize: "0.88rem", cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={streamInstall}
                  onChange={(e) => setStreamInstall(e.target.checked)}
                  disabled={pending}
                />
                <span>{t("Direct stream install (1× space, no local PKG copy)")}</span>
              </label>
            )}
            <details style={{ fontSize: "0.86rem", opacity: 0.92 }}>
              <summary style={{ cursor: "pointer" }}>
                {t("Auto-capture link (zero copy/paste)")}
              </summary>
              <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", alignItems: "center", marginTop: "0.45rem" }}>
                <a
                  className="button"
                  href="/orbit-capture.user.js"
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ textDecoration: "none" }}
                >
                  {t("Install Userscript")}
                </a>
                <button
                  type="button"
                  onClick={() => void copyBookmarklet()}
                >
                  {copiedBookmarklet ? t("Bookmarklet copied!") : t("Copy 1-tap Bookmarklet")}
                </button>
                <span className="fine" style={{ opacity: 0.85 }}>
                  {t("Userscript (Firefox/Kiwi/Edge/Safari Userscripts) auto-sends after captcha. Bookmarklet works in Chrome/Safari: save as a bookmark and tap it when Download appears.")}
                </span>
              </div>
            </details>
          </div>
        )}
        {autoSubmitError && <p role="alert">{autoSubmitError}</p>}
        {error?.id === session.id && <p role="alert">{error.message}</p>}
      </div>
      <div className="update-notice-actions">
        {session.active ? (
          <>
            {!session.ps4Launched && openOnPs4 && !consoleBrowser && session.state !== "validating" && (
              <button
                disabled={pending || session.state === "cancelled"}
                onClick={async () => {
                  setPending(true);
                  setError(null);
                  try {
                    await openOnPs4(session.id);
                  } catch (e) {
                    setError({ id: session.id, message: (e as Error).message });
                  } finally {
                    setPending(false);
                  }
                }}
              >
                {t("Open on PS4 instead")}
              </button>
            )}
            <button
              disabled={pending || session.state === "cancelled"}
              onClick={async () => {
                setPending(true);
                setError(null);
                try {
                  await cancel(session.id);
                } catch (e) {
                  setError({ id: session.id, message: (e as Error).message });
                } finally {
                  setPending(false);
                }
              }}
            >
              {pending || session.state === "cancelled"
                ? t("Cancelling…")
                : t("Cancel verification")}
            </button>
          </>
        ) : (
          <>
            {session.state === "queued" && (
              <button
                onClick={() => {
                  openQueue(session.jobId);
                  dismiss(session.id);
                }}
              >
                {t("View download")}
              </button>
            )}
            <button onClick={() => dismiss(session.id)}>
              {t("Dismiss")}
            </button>
          </>
        )}
      </div>
    </aside>
  );
}
