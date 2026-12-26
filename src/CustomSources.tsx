import { useRef, useState } from "react";
import { Icon } from "./components";
import { placeName, t, tn } from "./i18n";
import {
  bytes,
  type CustomSourcesState,
  type LocalSourceFile,
  type Storage,
} from "./types";

export function CustomSources({
  state,
  drives,
  paired,
  pair,
  onAction,
  onUpload,
  onScanFiles,
}: {
  state: CustomSourcesState | null;
  drives: Storage[];
  paired: boolean;
  pair?: () => void;
  onAction: (body: Record<string, unknown>) => Promise<CustomSourcesState>;
  onUpload: (file: File) => Promise<CustomSourcesState>;
  onScanFiles: () => Promise<LocalSourceFile[]>;
}) {
  const [url, setUrl] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [usbFiles, setUsbFiles] = useState<LocalSourceFile[] | null>(null);
  const [scanningUsb, setScanningUsb] = useState(false);
  const [manualDrive, setManualDrive] = useState(drives[0]?.id || "");
  const [manualPath, setManualPath] = useState("");
  const [editingUrlId, setEditingUrlId] = useState<string | null>(null);
  const [editingUrlVal, setEditingUrlVal] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);

  const sources = state?.sources || [];
  const customOnly = !!state?.customSourcesOnly;
  const working = busy || !!state?.busy;
  const hasUrlSources = sources.some((s) => !!s.url);

  async function runAction(body: Record<string, unknown>, onSuccess?: () => void) {
    if (!paired) {
      pair?.();
      return;
    }
    setBusy(true);
    setError("");
    try {
      const next = await onAction(body);
      if (next.taskState === "error" && next.taskMessage) setError(t(next.taskMessage));
      else onSuccess?.();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function scanUsb() {
    if (!paired) {
      pair?.();
      return;
    }
    setScanningUsb(true);
    setError("");
    try {
      const found = await onScanFiles();
      setUsbFiles(found);
      if (!manualDrive && drives[0]?.id) setManualDrive(drives[0].id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setScanningUsb(false);
    }
  }

  async function handleUpload(file: File | undefined) {
    if (!file) return;
    if (!paired) {
      pair?.();
      return;
    }
    setBusy(true);
    setError("");
    try {
      await onUpload(file);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  }

  return (
    <div className="custom-sources-section" data-setting="custom-sources">
      <div className="source-notice">
        <h2>{t("Custom sources")}</h2>
        <p>
          {t(
            "Add .gssource packages, plain JSON feeds, or GitHub releases by URL, from a USB drive, or uploaded from this device. Sources with an update link check automatically on startup and every 6 hours.",
          )}
        </p>
      </div>

      <button
        type="button"
        role="checkbox"
        aria-checked={customOnly}
        className="source-acknowledgement custom-sources-only-toggle"
        disabled={working}
        onClick={() => void runAction({ action: "settings", customSourcesOnly: !customOnly })}
      >
        <span className="choice-check" aria-hidden="true">
          {customOnly && <Icon name="check" />}
        </span>
        <span>
          <strong>{t("Only show custom sources")}</strong>
          <small className="custom-source-sub">
            {t("Hide the built-in catalogue in Discover and Browse.")}
          </small>
        </span>
      </button>

      <form
        className="custom-source-add-form"
        onSubmit={(e) => {
          e.preventDefault();
          const trimmed = url.trim();
          if (!trimmed) return;
          void runAction(
            {
              action: "add-url",
              url: trimmed,
              ...(name.trim() ? { name: name.trim() } : {}),
            },
            () => {
              setUrl("");
              setName("");
            },
          );
        }}
      >
        <div className="custom-source-fields">
          <input
            type="url"
            dir="ltr"
            placeholder="https://… (.gssource, .json, or GitHub releases)"
            aria-label={t("Source URL")}
            value={url}
            disabled={working}
            onChange={(e) => {
              setUrl(e.target.value);
              setError("");
            }}
          />
          <input
            type="text"
            placeholder={t("Optional name")}
            aria-label={t("Optional source name")}
            value={name}
            disabled={working}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="custom-source-actions-row">
          <button
            type="submit"
            className="primary"
            disabled={working || !url.trim()}
          >
            {working ? t("Working…") : t("Add source link")}
          </button>
          <button
            type="button"
            disabled={working || scanningUsb || !paired}
            onClick={() => void scanUsb()}
          >
            {scanningUsb ? t("Scanning USB…") : t("Import from USB")}
          </button>
          <input
            ref={fileInput}
            type="file"
            accept=".gssource,.json,.zip,application/json,application/zip"
            hidden
            onChange={(e) => void handleUpload(e.target.files?.[0])}
          />
          <button
            type="button"
            disabled={working || !paired}
            onClick={() => fileInput.current?.click()}
          >
            {t("Upload file")}
          </button>
          {hasUrlSources && (
            <button
              type="button"
              disabled={working}
              onClick={() => void runAction({ action: "refresh-all" })}
            >
              {t("Check updates")}
            </button>
          )}
        </div>
      </form>

      {state?.busy && state.taskMessage && (
        <p className="fine custom-source-status" role="status">
          {t(state.taskMessage)}
        </p>
      )}
      {error && (
        <p className="form-error" role="alert">
          {error}
        </p>
      )}

      {usbFiles !== null && (
        <div className="custom-usb-panel">
          <div className="custom-usb-header">
            <strong>{t("Files on connected drives")}</strong>
            <button type="button" onClick={() => setUsbFiles(null)}>
              {t("Hide")}
            </button>
          </div>
          {usbFiles.length ? (
            <ul className="custom-usb-list">
              {usbFiles.map((f) => (
                <li key={`${f.storageId}:${f.path}`} className="custom-usb-item">
                  <span>
                    <strong dir="ltr">{f.name}</strong>
                    <small>
                      {placeName(f.driveLabel)} · <span dir="ltr">{f.path}</span> ·{" "}
                      {f.sizeBytes >= 1e6 ? bytes(f.sizeBytes) : `${Math.max(1, Math.round(f.sizeBytes / 1024))} KB`}
                    </small>
                  </span>
                  <button
                    type="button"
                    disabled={working}
                    onClick={() =>
                      void runAction({
                        action: "add-file",
                        storageId: f.storageId,
                        path: f.path,
                      })
                    }
                  >
                    {t("Import")}
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="fine">
              {t("No .gssource or .json files found near the root of connected drives.")}
            </p>
          )}
          {drives.length > 0 && (
            <div className="custom-usb-manual">
              <select
                aria-label={t("Drive")}
                value={manualDrive || drives[0]?.id || ""}
                onChange={(e) => setManualDrive(e.target.value)}
              >
                {drives.map((d) => (
                  <option key={d.id} value={d.id}>
                    {placeName(d.label)}
                  </option>
                ))}
              </select>
              <input
                type="text"
                dir="ltr"
                placeholder="my-source.gssource"
                value={manualPath}
                onChange={(e) => setManualPath(e.target.value)}
              />
              <button
                type="button"
                disabled={working || !manualPath.trim()}
                onClick={() =>
                  void runAction(
                    {
                      action: "add-file",
                      storageId: manualDrive || drives[0]?.id,
                      path: manualPath.trim(),
                    },
                    () => setManualPath(""),
                  )
                }
              >
                {t("Import path")}
              </button>
            </div>
          )}
        </div>
      )}

      {sources.length > 0 && (
        <ul className="custom-source-list">
          {sources.map((src) => (
            <li key={src.id} className="custom-source-card">
              <div className="custom-source-main">
                <button
                  type="button"
                  role="checkbox"
                  aria-checked={src.enabled}
                  className="custom-source-toggle"
                  disabled={working}
                  onClick={() =>
                    void runAction({
                      action: src.enabled ? "disable" : "enable",
                      id: src.id,
                      enabled: !src.enabled,
                    })
                  }
                >
                  <span className="choice-check" aria-hidden="true">
                    {src.enabled && <Icon name="check" />}
                  </span>
                </button>
                <div className="custom-source-info">
                  <div className="custom-source-title-row">
                    <strong>{src.name}</strong>
                    <span className="custom-source-badge">{src.kind.toUpperCase()}</span>
                    {src.version && (
                      <span className="custom-source-ver">v{src.version}</span>
                    )}
                    {src.updatedRecently && src.previousVersion && (
                      <span className="custom-source-updated">
                        {t("Updated from {prev}", { prev: src.previousVersion })}
                      </span>
                    )}
                  </div>
                  <small>
                    {tn(src.titleCount, "{count} title", "{count} titles")} ·{" "}
                    {tn(src.releaseCount, "{count} option", "{count} options")}
                    {src.publisher ? ` · ${src.publisher}` : ""}
                  </small>
                  {src.url && (
                    <small className="custom-source-url" dir="ltr">
                      {src.url}
                    </small>
                  )}
                  {src.error && <small className="job-error">{src.error}</small>}
                  {editingUrlId === src.id && (
                    <form
                      className="custom-source-add-form"
                      style={{ marginTop: "8px" }}
                      onSubmit={(e) => {
                        e.preventDefault();
                        const nextUrl = editingUrlVal.trim();
                        void runAction(
                          { action: "set-url", id: src.id, url: nextUrl, refresh: !!nextUrl },
                          () => {
                            setEditingUrlId(null);
                            setEditingUrlVal("");
                          },
                        );
                      }}
                    >
                      <div className="custom-source-fields">
                        <input
                          type="url"
                          dir="ltr"
                          placeholder="https://… (.gssource, .json, or GitHub repo/releases)"
                          aria-label={t("Update URL")}
                          value={editingUrlVal}
                          disabled={working}
                          onChange={(e) => {
                            setEditingUrlVal(e.target.value);
                            setError("");
                          }}
                        />
                      </div>
                      <div className="custom-source-actions-row">
                        <button
                          type="submit"
                          className="primary"
                          disabled={working || !editingUrlVal.trim()}
                        >
                          {working ? t("Working…") : t("Save & check")}
                        </button>
                        {src.url && (
                          <button
                            type="button"
                            disabled={working}
                            onClick={() =>
                              void runAction(
                                { action: "set-url", id: src.id, url: "", refresh: false },
                                () => {
                                  setEditingUrlId(null);
                                  setEditingUrlVal("");
                                },
                              )
                            }
                          >
                            {t("Clear URL")}
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={working}
                          onClick={() => {
                            setEditingUrlId(null);
                            setEditingUrlVal("");
                            setError("");
                          }}
                        >
                          {t("Cancel")}
                        </button>
                      </div>
                    </form>
                  )}
                </div>
              </div>
              <div className="custom-source-buttons">
                {src.updatedRecently && (
                  <button
                    type="button"
                    disabled={working}
                    onClick={() => void runAction({ action: "acknowledge", id: src.id })}
                  >
                    {t("Dismiss")}
                  </button>
                )}
                {src.url && (
                  <button
                    type="button"
                    disabled={working}
                    onClick={() => void runAction({ action: "refresh", id: src.id })}
                  >
                    {t("Refresh")}
                  </button>
                )}
                <button
                  type="button"
                  disabled={working}
                  onClick={() => {
                    if (editingUrlId === src.id) {
                      setEditingUrlId(null);
                      setEditingUrlVal("");
                    } else {
                      setEditingUrlId(src.id);
                      setEditingUrlVal(src.url || "");
                      setError("");
                    }
                  }}
                >
                  {src.url ? t("Edit URL") : t("Set update URL")}
                </button>
                <button
                  type="button"
                  disabled={working}
                  onClick={() => void runAction({ action: "remove", id: src.id })}
                >
                  {t("Remove")}
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
