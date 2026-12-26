import { useEffect, useRef, useState, type ImgHTMLAttributes } from "react";
import { watchArtwork } from "./artworkVisibility";

type Props = Omit<
  ImgHTMLAttributes<HTMLImageElement>,
  "src" | "loading" | "fetchPriority" | "onError"
> & {
  src: string;
  fallbackSrc?: string | null;
  priority?: boolean;
};

/* Bounded in-memory cache of resolved /api/v1/art/ blob URLs so scrolling back
 * through custom-source grids shows Sony TMDB2 / proxied covers instantly. */
const artBlobCache = new Map<string, string>();
const ART_BLOB_LIMIT = 256;

function cacheArtBlob(key: string, blobUrl: string) {
  if (artBlobCache.has(key)) artBlobCache.delete(key);
  artBlobCache.set(key, blobUrl);
  while (artBlobCache.size > ART_BLOB_LIMIT) {
    const oldest = artBlobCache.keys().next().value;
    if (!oldest) break;
    const oldUrl = artBlobCache.get(oldest);
    artBlobCache.delete(oldest);
    if (oldUrl) URL.revokeObjectURL(oldUrl);
  }
}

export function Artwork(props: Props) {
  // A catalogue update starts a fresh attempt, even when this tile stays mounted.
  return (
    <ArtworkImage key={`${props.src}\n${props.fallbackSrc || ""}`} {...props} />
  );
}

function ArtworkImage({ src, fallbackSrc, priority = false, ...props }: Props) {
  const ref = useRef<HTMLImageElement>(null);
  const [visible, setVisible] = useState(priority);
  const [attempt, setAttempt] = useState(0);
  const [resolvedApiSrc, setResolvedApiSrc] = useState<string | null>(null);
  const sources = [
    ...new Set(
      [src, fallbackSrc, "/orbit.svg"].filter((url): url is string => !!url),
    ),
  ];
  const current = sources[attempt] || "/orbit.svg";
  const isApiArt = current.startsWith("/api/v1/art/");
  const load = priority || visible;

  useEffect(() => {
    if (!load && ref.current)
      return watchArtwork(ref.current, () => setVisible(true));
  }, [load]);

  useEffect(() => {
    if (!load || !isApiArt) {
      setResolvedApiSrc(null);
      return;
    }
    const cached = artBlobCache.get(current);
    if (cached) {
      setResolvedApiSrc(cached);
      return;
    }
    let alive = true;
    let timer = 0;
    const poll = async (tries: number) => {
      try {
        const res = await fetch(current, { cache: "no-store" });
        if (!alive) return;
        if (res.status === 200) {
          const blob = await res.blob();
          if (!alive) return;
          const url = URL.createObjectURL(blob);
          cacheArtBlob(current, url);
          setResolvedApiSrc(url);
          return;
        }
        if ((res.status === 202 || res.status === 503) && tries < 18) {
          timer = window.setTimeout(() => void poll(tries + 1), 450);
          return;
        }
      } catch {
        if (!alive) return;
        if (tries < 3) {
          timer = window.setTimeout(() => void poll(tries + 1), 600);
          return;
        }
      }
      if (alive) {
        setResolvedApiSrc(null);
        setAttempt((idx) => Math.min(idx + 1, sources.length - 1));
      }
    };
    setResolvedApiSrc(null);
    void poll(0);
    return () => {
      alive = false;
      if (timer) window.clearTimeout(timer);
    };
  }, [load, isApiArt, current, sources.length]);

  const imgSrc = !load ? undefined : isApiArt ? resolvedApiSrc || undefined : current;
  return (
    <img
      {...props}
      ref={ref}
      src={imgSrc}
      loading="eager"
      fetchPriority={priority ? "high" : "auto"}
      onError={() =>
        setAttempt((idx) => Math.min(idx + 1, sources.length - 1))
      }
    />
  );
}
