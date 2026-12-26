import { useState } from "react";
import { api } from "./api";
import { Icon } from "./components";
import { t } from "./i18n";

// Whether finished packages install automatically, and whether a downloaded PKG
// or FPKG is deleted once the PS4 reports it installed.
export function PackageSetting({
  enabled,
  autoInstall,
  sequentialInstall,
  refresh,
}: {
  enabled: boolean;
  autoInstall?: boolean;
  sequentialInstall?: boolean;
  refresh: () => Promise<unknown>;
}) {
  const [pending, setPending] = useState(false),
    [error, setError] = useState("");
  const change = async (body: Record<string, boolean>) => {
    setPending(true);
    setError("");
    try {
      await api("/settings/installation", body);
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setPending(false);
    }
  };
  return (
    <section className="archive-setting">
      <h2 className="download-storage-heading">{t("Installed packages")}</h2>
      <p>{t("Orbit can install finished PKG and FPKG downloads automatically and delete packages once they have installed on your PS4 to free up space. If installation fails, the package is kept so you can try again.")}</p>
      {typeof autoInstall === "boolean" && (
        <button
          type="button"
          role="checkbox"
          aria-checked={autoInstall}
          className="source-acknowledgement"
          disabled={pending}
          onClick={() => void change({ autoInstall: !autoInstall })}
        >
          <span className="choice-check" aria-hidden="true">
            {autoInstall && <Icon name="check" />}
          </span>
          <span>{t("Auto-install packages after downloading")}</span>
        </button>
      )}
      {typeof sequentialInstall === "boolean" && (
        <button
          type="button"
          role="checkbox"
          aria-checked={sequentialInstall}
          className="source-acknowledgement"
          disabled={pending}
          onClick={() =>
            void change(
              !sequentialInstall
                ? { sequentialInstall: true, autoInstall: true }
                : { sequentialInstall: false },
            )
          }
        >
          <span className="choice-check" aria-hidden="true">
            {sequentialInstall && <Icon name="check" />}
          </span>
          <span>{t("Download and install one package at a time (saves HDD space)")}</span>
        </button>
      )}
      <button
        type="button"
        role="checkbox"
        aria-checked={enabled}
        className="source-acknowledgement"
        disabled={pending}
        onClick={() => void change({ deletePackages: !enabled })}
      >
        <span className="choice-check" aria-hidden="true">
          {enabled && <Icon name="check" />}
        </span>
        <span>{t("Delete packages after installing")}</span>
      </button>
      {error && (
        <p className="form-error" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}
