import { useCallback, useEffect, useRef, useState } from "react";
import { api, apiUpload, ApiError, setToken } from "./api";
import { groupGames } from "./catalog";
import { t } from "./i18n";
import { useSnapshot } from "./useSnapshot";
import type { SavedFilter } from "./browse";
import type {
  Bundle,
  BrowserSession,
  CustomDownloadStatus,
  CustomSourcesState,
  Game,
  GameUpdate,
  LocalSourceFile,
  Release,
  Job,
  SourceId,
  SourceSettings,
  Storage,
  System,
} from "./types";
// An older service answers 404 for endpoints it doesn't have.
const missing = <T,>(fallback: T) => (e: unknown) => {
  if (e instanceof ApiError && e.status === 404) return fallback;
  throw e;
};
export function useOrbit() {
  const [addons, setAddons] = useState<Game[]>([]);
  const [updates, setUpdates] = useState<GameUpdate[]>([]);
  // Download all: polled while one runs or while a page shows its progress.
  const [bundle, setBundle] = useSnapshot<Bundle | null>(null);
  const bundleWatchers = useRef(0),
    bundleLoaded = useRef(false),
    bundleActive = useRef(false);
  const [games, setGames] = useState<Game[]>([]),
    [favorites, setFavorites] = useSnapshot<string[]>([]),
    [savedFilters, setSavedFilters] = useSnapshot<SavedFilter[]>([]),
    [jobs, setJobs] = useSnapshot<Job[]>([]),
    [storage, setStorage] = useSnapshot<Storage[]>([]);
  const [ready, setReady] = useState(false);
  const [browser, setBrowser] = useSnapshot<BrowserSession | null>(null);
  const [system, setSystem] = useSnapshot<System | null>(null),
    [sources, setSources] = useSnapshot<SourceSettings | null>(null),
    [customSources, setCustomSources] = useSnapshot<CustomSourcesState | null>(null),
    [error, setError] = useState("");
  const alive = useRef(true),
    polling = useRef<Promise<void> | null>(null),
    catalogKey = useRef(""),
    catalogWantedKey = useRef(""),
    catalogPending = useRef<Promise<void> | null>(null),
    localSessionLoaded = useRef(false);
  const loadCatalogs = useCallback((wantedKey: string) => {
    catalogWantedKey.current = wantedKey;
    if (catalogPending.current) return;
    const job = (async () => {
      try {
        while (alive.current && catalogKey.current !== catalogWantedKey.current) {
          const targetKey = catalogWantedKey.current;
          const catalogue = await api<Release[]>("/catalog", undefined, 45000);
          if (!alive.current) return;
          const customCat = await api<Release[]>("/custom-sources/catalog", undefined, 45000).catch(
            missing<Release[]>([]),
          );
          if (!alive.current) return;
          const extra = await api<Release[]>("/addons", undefined, 45000).catch(
            missing<Release[]>([]),
          );
          if (!alive.current) return;
          const gameUpdates = await api<GameUpdate[]>("/game-updates", undefined, 45000).catch(
            missing<GameUpdate[]>([]),
          );
          if (!alive.current) return;
          setGames(groupGames([...catalogue, ...customCat]));
          setAddons(groupGames(extra));
          setUpdates(gameUpdates);
          catalogKey.current = targetKey;
          setReady(true);
        }
      } catch {
        // Leave catalogKey unchanged so the next poll retries quietly while
        // /system and /downloads remain live.
      } finally {
        catalogPending.current = null;
      }
    })();
    catalogPending.current = job;
  }, []);
  const refresh = useCallback(() => {
    if (polling.current) return polling.current;
    const request = (async () => {
      try {
        const [sys, sourceSettings, csState] = await Promise.all([
          api<System>("/system"),
          api<SourceSettings>("/sources"),
          api<CustomSourcesState | null>("/custom-sources").catch(
            missing<CustomSourcesState | null>(null),
          ),
        ]);
        if (!alive.current) return;
        setSources(sourceSettings);
        setCustomSources(csState);
        if (
          sys.localSessionAvailable &&
          (!localSessionLoaded.current || !sys.paired)
        ) {
          const session = await api<{ token: string; pairCode: string }>(
            "/session",
          );
          if (!alive.current) return;
          setToken(session.token);
          localSessionLoaded.current = true;
          sys.paired = true;
        }
        if (sys.paired) {
          const [queue, drives, savedFavorites, filters, providerBrowser] =
            await Promise.all([
              api<Job[]>("/downloads"),
              api<Storage[]>("/storage"),
              api<string[]>("/favorites"),
              api<SavedFilter[]>("/filters"),
              api<BrowserSession>("/browser"),
            ]);
          if (alive.current) {
            setJobs(queue);
            setStorage(drives);
            setFavorites(savedFavorites);
            setSavedFilters(filters);
            setBrowser(providerBrowser);
          }
          if (alive.current && (!bundleLoaded.current || bundleActive.current || bundleWatchers.current > 0)) {
            const status = await api<Bundle>("/bundles").catch(missing<Bundle | null>(null));
            bundleLoaded.current = true;
            bundleActive.current = !!status && (status.state === "running" || status.state === "page");
            if (alive.current) setBundle(status);
          }
        } else {
          setJobs([]);
          setStorage([]);
          setFavorites([]);
          setSavedFilters([]);
          setBrowser(null);
          setBundle(null);
          bundleLoaded.current = false;
          bundleActive.current = false;
        }
        if (!alive.current) return;
        setSystem(sys);
        setError("");
        const key = JSON.stringify([
          sys.version,
          sys.catalogueRevision,
          sys.customSourcesOnly,
          sys.customSourcesRevision,
          sourceSettings.noticeVersion,
          sourceSettings.acknowledged,
          sourceSettings.enabled,
          sourceSettings.options.map((source) => [
            source.id,
            source.releaseCount,
          ]),
        ]);
        if (catalogKey.current !== key) loadCatalogs(key);
      } catch (e) {
        if (alive.current)
          setError(
            e instanceof ApiError
              ? e.message
              : t("Connection lost. Reconnecting to Orbit…"),
          );
      } finally {
        polling.current = null;
      }
    })();
    polling.current = request;
    return request;
  }, [loadCatalogs, setBrowser, setBundle, setCustomSources, setFavorites, setJobs, setSavedFilters, setSources, setStorage, setSystem]);
  useEffect(() => {
    alive.current = true;
    void refresh();
    const timer = setInterval(() => {
      void refresh();
    }, 2000);
    return () => {
      alive.current = false;
      clearInterval(timer);
    };
  }, [refresh]);
  const pair = async (code: string) => {
    const result = await api<{ token: string }>("/pair", { code });
    setToken(result.token);
    await polling.current;
    await refresh();
  };
  const download = async (
    releaseId: string,
    storageId: string,
    delivery: "direct" | "torbox" = "direct",
  ) => {
    await api("/downloads", { releaseId, storageId, delivery });
    await polling.current;
    await refresh();
  };
  const openProvider = async (
    releaseId: string,
    storageId: string,
    remote = false,
  ) => {
    const status = await api<BrowserSession>("/browser", {
      action: "start",
      returnToOrbit: !remote,
      remote,
      releaseId,
      storageId,
    });
    if (alive.current) setBrowser(status);
    await polling.current;
    await refresh();
  };
  const submitProvider = async (
    id: string,
    url: string,
    streamInstall = false,
  ) => {
    const status = await api<BrowserSession>("/browser", {
      action: "submit",
      id,
      url,
      streamInstall,
    });
    if (alive.current) setBrowser(status);
    await polling.current;
    await refresh();
  };
  const openProviderOnPs4 = async (id: string) => {
    const status = await api<BrowserSession>("/browser", {
      action: "open-ps4",
      id,
    });
    if (alive.current) setBrowser(status);
    await polling.current;
    await refresh();
  };
  const cancelProvider = async (id: string) => {
    const status = await api<BrowserSession>("/browser", {
      action: "cancel",
      id,
    });
    if (alive.current) setBrowser(status);
    await polling.current;
    await refresh();
  };
  const streamLinkUrl = async (url: string) => {
    const started = await api<{
      id: string;
      state: "idle" | "checking" | "done";
      items: Array<{ state: "waiting" | "checking" | "queued" | "failed"; message: string }>;
    }>("/links", { urls: [url], streamInstall: true });
    let status = started;
    for (let i = 0; i < 60 && alive.current && status.state === "checking"; i++) {
      await new Promise((r) => setTimeout(r, 500));
      if (!alive.current) return;
      const next = await api<typeof started>("/links").catch(() => null);
      if (next && next.id === started.id) status = next;
    }
    const item = status.items?.[0];
    if (item && item.state === "failed")
      throw new Error(t(item.message || "Could not start direct stream."));
    await polling.current;
    await refresh();
  };
  const action = async (id: string, name: string, deletePartial = false, password?: string) => {
    await api(`/downloads/${id}/${name}`, { deletePartial, ...(password === undefined ? {} : { password }) });
    await polling.current;
    await refresh();
  };
  // Download all and Update: the answer is the bundle's status.
  const changeBundle = async (body: Record<string, unknown>) => {
    const status = await api<Bundle>("/bundles", body);
    bundleActive.current = status.state === "running" || status.state === "page";
    if (alive.current) setBundle(status);
    await polling.current;
    await refresh();
    return status;
  };
  const startBundle = (body: Record<string, unknown>) => changeBundle(body);
  const cancelBundle = (id: string) => changeBundle({ action: "cancel", id });
  // A page that shows a bundle's progress keeps it fresh while open.
  const watchBundle = useCallback(() => {
    bundleWatchers.current += 1;
    return () => {
      bundleWatchers.current -= 1;
    };
  }, []);
  const clearHistory = async (status: "complete" | "cancelled") => {
    await api("/downloads/clear-history", { status });
    await polling.current;
    await refresh();
  };
  // The last favourite added or removed, for the notice every look shows.
  const [favoriteNotice, setFavoriteNotice] = useState<{ added: boolean; at: number } | null>(null);
  const favorite = async (gameId: string, value: boolean) => {
    await api<string[]>("/favorites", { gameId, favorite: value });
    setFavoriteNotice({ added: value, at: Date.now() });
    await polling.current;
    await refresh();
  };
  // Save or delete a saved filter; the answer is the whole list.
  const changeSavedFilters = async (body: Record<string, unknown>) => {
    setSavedFilters(await api<SavedFilter[]>("/filters", body));
  };
  const saveSources = async (enabled: SourceId[], noticeVersion: number) => {
    await api("/sources", { enabled, acknowledged: true, noticeVersion });
    await polling.current;
    catalogKey.current = "";
    await refresh();
  };
  const customSourceAction = async (body: Record<string, unknown>) => {
    let state = await api<CustomSourcesState>("/custom-sources", body);
    if (alive.current) setCustomSources(state);
    while (alive.current && state.busy) {
      await new Promise((r) => setTimeout(r, 600));
      if (!alive.current) return state;
      state = await api<CustomSourcesState>("/custom-sources");
      if (alive.current) setCustomSources(state);
    }
    catalogKey.current = "";
    await polling.current;
    await refresh();
    return state;
  };
  const uploadCustomSource = async (file: File) => {
    const buf = await file.arrayBuffer();
    const state = await apiUpload<CustomSourcesState>(
      `/custom-sources/upload?name=${encodeURIComponent(file.name)}`,
      buf,
    );
    if (alive.current) setCustomSources(state);
    catalogKey.current = "";
    await polling.current;
    await refresh();
    return state;
  };
  const scanLocalSourceFiles = () => api<LocalSourceFile[]>("/custom-sources/files");
  const loadCustomGameReleases = async (gameId: string) => {
    const res = await api<{ releases: Release[] }>(`/custom-sources/game?id=${encodeURIComponent(gameId)}`);
    return res.releases;
  };
  const downloadCustom = async (
    releaseId: string,
    gameId: string,
    storageId: string,
    delivery?: "direct" | "torbox",
  ) => {
    const res = await api<{ id?: string; state?: string; message?: string }>(
      "/custom-sources/download",
      { releaseId, gameId, storageId, ...(delivery ? { delivery } : {}) },
    );
    if (res.id) {
      await polling.current;
      await refresh();
      return;
    }
    while (alive.current) {
      await new Promise((r) => setTimeout(r, 400));
      if (!alive.current) return;
      const st = await api<CustomDownloadStatus>("/custom-sources/download");
      if (st.state === "queued") break;
      if (st.state === "failed") throw new Error(t(st.message || "Could not start download."));
    }
    await polling.current;
    await refresh();
  };
  return {
    games, addons, updates,
    bundle,
    startBundle,
    cancelBundle,
    watchBundle,
    browser,
    ready,
    openProvider,
    submitProvider,
    openProviderOnPs4,
    cancelProvider,
    streamLinkUrl,
    favorites,
    favorite,
    favoriteNotice,
    savedFilters,
    changeSavedFilters,
    clearHistory,
    jobs,
    storage,
    system,
    sources,
    customSources,
    error,
    refresh,
    pair,
    download,
    downloadCustom,
    loadCustomGameReleases,
    customSourceAction,
    uploadCustomSource,
    scanLocalSourceFiles,
    action,
    saveSources,
  };
}
