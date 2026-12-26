// Download from links (POST /api/v1/links): files outside the catalogue, from a
// direct link the user pastes. The PS4 checks each link, then they join Downloads
// like any game. Also gives a paused or failed link download a fresh link
// (POST /api/v1/downloads/<id>/replace-link), keeping the part already downloaded.
import { useEffect, useRef, useState } from "react";
import { api } from "./api";
import { Icon, Modal } from "./components";
import { Select } from "./Select";
import { bytes, type Job, type Storage } from "./types";
import { placeName, t } from "./i18n";

export interface LinkItem {
  host: string;
  filename: string;
  state: "waiting" | "checking" | "queued" | "failed";
  message: string;
  jobId: string;
}
export interface LinksStatus {
  id: string;
  state: "idle" | "checking" | "done";
  replaceJobId: string;
  items: LinkItem[];
}

export const MAX_LINKS = 20;

// One link per line; blank lines and the spaces around a link don't count.
export function parseLinks(text: string): string[] {
  return text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}

// What stops these links being sent, in the PS4's words; "" when they can go.
export function linkProblem(links: string[], allowHttp = false): string {
  if (!links.length) return t("Paste at least one link.");
  if (links.length > MAX_LINKS) return t("Add up to 20 links at a time.");
  const pattern = allowHttp ? /^https?:\/\/[^\s#]+$/i : /^https:\/\/[^\s#]+$/i;
  for (let i = 0; i < links.length; i++) {
    if (!pattern.test(links[i]))
      return allowHttp
        ? t("Link {number} isn't a download link that starts with http:// or https://.", { number: i + 1 })
        : t("Link {number} isn't a download link that starts with https://.", { number: i + 1 });
    const first = links.indexOf(links[i]);
    if (first < i) return t("Link {number} is the same as link {other}.", { number: i + 1, other: first + 1 });
  }
  return "";
}

const stateLabels: Record<LinkItem["state"], string> = {
  waiting: /* i18n */ "Waiting",
  checking: /* i18n */ "Checking…",
  queued: /* i18n */ "Added",
  failed: /* i18n */ "Not added",
};

export function AddLinks({
  drives,
  preferred,
  autoInstall,
  sequentialInstall,
  replace,
  close,
  refresh,
}: {
  drives: Storage[];
  preferred?: string;
  autoInstall?: boolean;
  sequentialInstall?: boolean;
  // A paused or failed link download that takes a fresh link.
  replace?: Job;
  close: () => void;
  refresh: () => Promise<unknown>;
}) {
  const [text, setText] = useState("");
  const [storageId, setStorageId] = useState(
    drives.find((d) => d.id === preferred)?.id || drives[0]?.id || "",
  );
  const [autoInstallLinks, setAutoInstallLinks] = useState(autoInstall !== false);
  const [sequentialLinks, setSequentialLinks] = useState(sequentialInstall === true);
  const [streamInstall, setStreamInstall] = useState(false);
  const replaceStream = replace?.delivery === "stream";
  const [status, setStatus] = useState<LinksStatus | null>(null);
  const [error, setError] = useState("");
  const [sending, setSending] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);
  const checking = sending || status?.state === "checking";
  const links = parseLinks(text);

  function focusTextarea(pos: number) {
    requestAnimationFrame(() => {
      const el = textareaRef.current;
      if (!el) return;
      el.focus();
      el.setSelectionRange(pos, pos);
    });
  }

  async function pasteFromClipboard() {
    setError("");
    if (!navigator.clipboard?.readText) {
      setError(t("Clipboard access wasn't allowed here. Tap inside the box and paste — new lines are added automatically."));
      textareaRef.current?.focus();
      return;
    }
    try {
      const pasted = (await navigator.clipboard.readText()).trim();
      if (!pasted) {
        setError(t("Clipboard is empty."));
        return;
      }
      if (replace) {
        setText(pasted);
        focusTextarea(pasted.length);
      } else {
        const base = text.trimEnd();
        const next = base ? `${base}\n${pasted}\n` : `${pasted}\n`;
        setText(next);
        focusTextarea(next.length);
      }
    } catch {
      setError(t("Clipboard access wasn't allowed here. Tap inside the box and paste — new lines are added automatically."));
      textareaRef.current?.focus();
    }
  }

  function insertNewLine() {
    const el = textareaRef.current;
    const start = el ? el.selectionStart : text.length;
    const end = el ? el.selectionEnd : text.length;
    const next = `${text.slice(0, start)}\n${text.slice(end)}`;
    setText(next);
    setError("");
    focusTextarea(start + 1);
  }

  function handleTextareaPaste(e: React.ClipboardEvent<HTMLTextAreaElement>) {
    if (replace) return;
    const pasted = e.clipboardData.getData("text").trim();
    if (!pasted) return;
    const el = e.currentTarget;
    const start = el.selectionStart;
    const end = el.selectionEnd;
    const before = text.slice(0, start);
    const after = text.slice(end);
    const needLead = before.length > 0 && !before.endsWith("\n");
    const needTrail = !after.startsWith("\n");
    const inserted = `${needLead ? "\n" : ""}${pasted}${needTrail ? "\n" : ""}`;
    e.preventDefault();
    const next = `${before}${inserted}${after}`;
    setText(next);
    setError("");
    focusTextarea(before.length + inserted.length);
  }

  // Follows the PS4's check of this batch until every link is added or refused.
  async function follow(batch: string) {
    while (alive.current) {
      await new Promise((resolve) => setTimeout(resolve, 700));
      if (!alive.current) return;
      const next = await api<LinksStatus>("/links").catch(() => null);
      if (!alive.current) return;
      if (!next || next.id !== batch) continue;
      setStatus(next);
      void refresh().catch(() => {});
      if (next.state !== "checking") return;
    }
  }
  async function submit() {
    const allowHttp = replace ? replaceStream : streamInstall;
    const problem = replace ? linkProblem(links.slice(0, 1), allowHttp) : linkProblem(links, allowHttp);
    if (problem) { setError(problem); return; }
    if (replace && links.length > 1) { setError(t("Paste one link.")); return; }
    if (!replace && !streamInstall && !storageId) { setError(t("Connect a drive first.")); return; }
    setSending(true);
    setError("");
    try {
      const started = replace
        ? await api<LinksStatus>(`/downloads/${replace.id}/replace-link`, { url: links[0] })
        : await api<LinksStatus>("/links", streamInstall
            ? { urls: links, streamInstall: true, ...(storageId ? { storageId } : {}) }
            : {
                urls: links,
                storageId,
                autoInstall: autoInstallLinks,
                sequentialInstall: sequentialLinks,
              });
      setStatus(started);
      setSending(false);
      await follow(started.id);
    } catch (e) {
      setError(t((e as Error).message));
      setSending(false);
    }
  }
  const title = replace ? t("Replace link") : t("Download from links");
  const added = status?.items.filter((i) => i.state === "queued").length || 0;
  const fallbackCount = status?.items.filter(
    (i) => i.state === "queued" && i.message && i.message !== "Added to Downloads.",
  ).length || 0;
  return (
    <Modal title={title} className="add-links" close={() => { if (!sending) close(); }}>
      <form className="archive-password-form add-links-form" onSubmit={(e) => { e.preventDefault(); if (!status) void submit(); }}>
        <h2>{title}</h2>
        {!status ? (
          <>
            <p>
              {replace
                ? replaceStream
                  ? t("Paste a fresh link to the same PS4 PKG file to retry direct installation.")
                  : t("Paste a fresh link to the same file. The part already downloaded is kept.")
                : t("Paste direct download links, one per line, up to 20. ZIP, 7z and RAR files unpack like games.")}
            </p>
            {replace && <p className="fine">{replace.title || replace.filename}</p>}
            <div className="add-links-field">
              <div className="add-links-field-header">
                <label htmlFor="add-links-input">{replace ? t("New link") : t("Links")}</label>
                <div className="add-links-field-tools">
                  <button
                    type="button"
                    className="add-links-tool"
                    disabled={checking}
                    onClick={() => void pasteFromClipboard()}
                  >
                    {t("Paste")}
                  </button>
                  {!replace && (
                    <button
                      type="button"
                      className="add-links-tool"
                      disabled={checking}
                      onClick={insertNewLine}
                    >
                      {t("New line")}
                    </button>
                  )}
                </div>
              </div>
              <textarea
                id="add-links-input"
                ref={textareaRef}
                data-initial-focus
                dir="ltr"
                rows={replace ? 2 : 6}
                spellCheck={false}
                autoComplete="off"
                placeholder="https://"
                value={text}
                disabled={checking}
                onPaste={handleTextareaPaste}
                onChange={(e) => { setText(e.target.value); setError(""); }}
              />
            </div>
            {!replace && (
              <>
                <button
                  type="button"
                  role="checkbox"
                  aria-checked={streamInstall}
                  className="source-acknowledgement"
                  disabled={checking}
                  onClick={() => { setStreamInstall(!streamInstall); setError(""); }}
                >
                  <span className="choice-check" aria-hidden="true">
                    {streamInstall && <Icon name="check" />}
                  </span>
                  <span>{t("Install directly on PS4 (no local copy)")}</span>
                </button>
                {streamInstall ? (
                  <p className="fine">
                    {t("Streams direct PS4 PKG links one at a time in order (GAME, UPDATE, then DLC) straight into the PS4 installer without saving a copy on your drive. ZIP, 7z and RAR links in the list automatically download and install to your drive. Keep Orbit open while installing.")}
                  </p>
                ) : (
                  <>
                    <Select
                      label={t("Destination drive")}
                      value={storageId}
                      onChange={setStorageId}
                      disabled={checking}
                      options={drives.map((d) => ({
                        value: d.id,
                        label: `${placeName(d.label)} · ${t("{size} free", { size: bytes(d.freeBytes) })}`,
                      }))}
                    />
                    <button
                      type="button"
                      role="checkbox"
                      aria-checked={autoInstallLinks}
                      className="source-acknowledgement"
                      disabled={checking}
                      onClick={() => setAutoInstallLinks(!autoInstallLinks)}
                    >
                      <span className="choice-check" aria-hidden="true">
                        {autoInstallLinks && <Icon name="check" />}
                      </span>
                      <span>{t("Auto-install after downloading")}</span>
                    </button>
                    <button
                      type="button"
                      role="checkbox"
                      aria-checked={sequentialLinks}
                      className="source-acknowledgement"
                      disabled={checking}
                      onClick={() => {
                        const next = !sequentialLinks;
                        setSequentialLinks(next);
                        if (next) setAutoInstallLinks(true);
                      }}
                    >
                      <span className="choice-check" aria-hidden="true">
                        {sequentialLinks && <Icon name="check" />}
                      </span>
                      <span>{t("Download and install one at a time (saves HDD space)")}</span>
                    </button>
                    {(autoInstallLinks || sequentialLinks) && (
                      <p className="fine">
                        {sequentialLinks
                          ? t("Downloads one item at a time and waits for each install to finish before starting the next: GAME, UPDATE, other files, then DLC.")
                          : t("Installs in order: GAME, UPDATE, other files, then DLC.")}
                      </p>
                    )}
                  </>
                )}
              </>
            )}
            {error && <p className="job-error" role="alert">{error}</p>}
            <div className="actions">
              <button className="primary" type="submit" disabled={checking || !links.length}>
                {replace ? t("Replace link") : streamInstall ? t("Install on PS4") : t("Download")}
              </button>
              <button type="button" disabled={sending} onClick={close}>{t("Cancel")}</button>
            </div>
          </>
        ) : (
          <>
            <p role="status">
              {status.state === "checking"
                ? t("Checking each link before adding it to Downloads…")
                : replace
                  ? status.items[0]?.state === "queued" ? t("Link replaced. The download continues.") : t("The link wasn't replaced.")
                  : fallbackCount > 0
                    ? t("{added} of {total} added to Downloads. {count} will download & install (cannot stream directly).", { added, total: status.items.length, count: fallbackCount })
                    : t("{added} of {total} added to Downloads.", { added, total: status.items.length })}
            </p>
            <ol className="link-results">
              {status.items.map((item, i) => (
                <li key={i} className={`link-result ${item.state}`}>
                  <strong dir="auto">{item.filename || item.host}</strong>
                  <span className={`status ${item.state === "failed" ? "error" : item.state === "queued" ? "complete" : "queued"}`}>
                    {t(stateLabels[item.state])}
                  </span>
                  {item.state === "failed" && item.message && <small className="job-error">{t(item.message)}</small>}
                  {item.state === "queued" && item.message && item.message !== "Added to Downloads." && (
                    <small className="fine">{t(item.message)}</small>
                  )}
                  {item.filename && item.host && <small dir="ltr">{item.host}</small>}
                </li>
              ))}
            </ol>
            <div className="actions">
              <button className="primary" type="button" disabled={status.state === "checking"} onClick={close} data-initial-focus>
                {t("Done")}
              </button>
              {!replace && status.state !== "checking" && (
                <button type="button" onClick={() => { setStatus(null); setText(""); }}>
                  {t("Add more links")}
                </button>
              )}
            </div>
          </>
        )}
      </form>
    </Modal>
  );
}
