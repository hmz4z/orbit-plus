# Orbit Plus (Beta)

A native PS4 homebrew download, package, and custom-source manager — built as an independent open-source fork of **Orbit Store**.

> **Title ID:** `ORBP00001` (`UP9000-ORBP00001_00-ORBITPLUSTV00001`)  
> **License:** GPL-3.0-or-later

---

## Background — What Orbit Does

Orbit Plus builds on the original Orbit architecture:

- **Native PS4 TV app** with controller-first navigation (`Crossbar`, `Cinema`, and `Panorama` layouts), artwork caching, and multi-language support.
- **Background PS4 ELF service** handling queued downloads, SHA-256 / size checks, on-console archive extraction (`.zip`, `.7z`, `.rar`), and PS4 package installation.
- **Phone & PC Web UI** over your local network (paired via on-screen code) for pasting links, uploading custom source files, managing storage, and checking logs.
- **Library & Storage management** across internal and external PS4 drives, plus optional push notifications.

## What Orbit Plus Adds

- **Resumable direct-stream PS4 installs (1× disk space):** Direct-install `.pkg` streams now run over a fixed loopback port with persistent BGFT task IDs, stable stream tokens, and saved resolved URLs — surviving pauses, network drops, PS4 Rest Mode, service restarts, and abrupt console reboots without losing progress.
- **High-throughput parallel streaming with adaptive pacing:** Uses a multi-connection sliding-window ring buffer with dynamic chunk-size growth (`2 MiB → 16 MiB`), launch pacing, head-chunk priority (avoiding BGFT's ~20 s read timeout), and resilient AIMD concurrency recovery on rate-limited or requests-per-minute-throttled servers.
- **Smart range fallback & expiry protection:** Servers that do not support byte ranges fall back automatically to sequential download + auto-install, while expired links returning HTML pages during a resume preserve BGFT progress so you can use **Replace link** and keep going.
- **Multi-link paste & mixed-batch handling:** Paste multiple links separated by newlines in one go; archives (`.zip` / `.7z` / `.rar`) mixed into a direct-install batch automatically queue as download-and-install instead of blocking the batch.
- **Duplicate-stream guard & live mirror switching:** Prevents accidentally registering duplicate BGFT tasks for the same package and lets you swap mirrors via **Replace link** mid-download without starting over.
- **Clean, self-contained distribution:** Ships with **zero bundled catalogs, zero built-in third-party sources, and zero copyrighted content** — plus automated GitHub Actions builds and one-click in-app updates via GitHub Releases.
- **Firmware 13.52 / 14.00 / 14.02 / 14.04 support:** Payloads and bundled `elfldr` are built from pinned, byte-verified upstream commits (`ps4-payload-dev/sdk` `ec404898` and `ps4-payload-dev/elfldr` `7c06abbf`).
- **Automatic USB error log export:** Whenever a startup, transfer, package-install, API, starter, or TV-app error occurs while a writable USB drive is inserted (`/mnt/usb0`–`/mnt/usb7`), sanitized diagnostics and logs (`error-events.log`, `error-report-latest.json`, `service-trace.log`, `starter.log`, `native-startup.log`) are written automatically to `<USB>/orbit-logs/`.

---

## Bring Your Own Sources (`.gssource` / `.json`)

Orbit Plus ships completely empty by default. You control everything you browse or download:

1. **Custom source URL (`https://`):** Open **Sources / Settings → Custom Sources** (in the PS4 TV app or Web UI) and paste an `https://` link to a `.gssource` archive, a plain `.json` package feed, or a GitHub repository/releases URL. Sources with a URL check for updates automatically on startup and every 6 hours.
2. **Upload from phone or PC:** Upload a `.gssource` or `.json` file directly from the paired Web UI.
3. **Import from USB / PS4 storage:** Place a `.gssource` or `.json` file on a connected USB drive and import it from the Custom Sources screen.
4. **Direct links:** Paste one or more direct `http://` / `https://` URLs to `.pkg` or archive files straight into **Downloads**.

---

## Installation & Updates

1. Download **`orbit_plus_ps4.pkg`** from the [Releases](https://github.com/hmz4z/orbit-plus/releases/latest) page.
2. Install the `.pkg` on your jailbroken PS4 using your package installer (`ORBP00001` installs side-by-side without overwriting `ORBT00002`).
3. Launch **Orbit Plus** from the PS4 home screen.
4. For future releases, open **Settings → Updates & startup** (or **Updates** in the Web UI) and press **Update** — Orbit Plus verifies the SHA-256 checksum from GitHub Releases before installing.

---

## Troubleshooting & USB Error Logs

If any error occurs during startup, ELF loading, downloads/transfers, package installation, or API calls while a writable USB drive is plugged into your PS4 (`/mnt/usb0`–`/mnt/usb7`), **Orbit Plus automatically saves diagnostic logs directly to `<USB>/orbit-logs/`**:

- `error-events.log` — timestamped error entries (app version, PS4 firmware, trigger, detail, and status code)
- `error-report-latest.json` — sanitized diagnostic snapshot (never includes game titles, download URLs, file paths, passwords, or tokens)
- `service-trace.log` — recent in-memory service trace log
- `starter.log` & `native-startup.log` — boot starter and TV-app startup logs

To capture logs for troubleshooting or a bug report, keep a USB drive inserted while reproducing the issue and grab `<USB>/orbit-logs/` on your PC.

---

## Building from Source

The entire build pipeline uses open-source community toolchains (`ps4-payload-sdk` and `OpenOrbis-PS4-Toolchain`):

```bash
# 1. Build PS4 SDK, payload, and app Docker images
docker build -f tools/Dockerfile.sdk.ps4 -t orbit-sdk-ps4:0.9-fw1404 .
docker build -f Dockerfile -t orbit-build-ps4:0.2 .
docker build -f app/Dockerfile -t orbit-app-build:0.2 app

# 2. Fetch pinned open-source build dependencies (cJSON, elfldr, CA bundle)
python3 tools/bootstrap.py

# 3. Build frontend and embedded assets
npm ci
python3 -m venv .venv
npm run build

# 4. Build browser helper shortcut & PS4 background payload (build/orbit_store.elf)
python3 tools/embed-launcher.py
docker run --rm --entrypoint bash -v "$PWD:/work" -w /work orbit-app-build:0.2 -c "bash launcher/tools/build.sh"
docker run --rm --entrypoint bash -v "$PWD:/work" -w /work orbit-build-ps4:0.2 -c "make payload"

# 5. Build and verify installable PS4 PKG (app/dist/UP9000-ORBP00001_00-ORBITPLUSTV00001.pkg)
docker run --rm --entrypoint bash -v "$PWD:/work" -w /work orbit-app-build:0.2 -c "make -C app pkg && bash app/tools/verify-package.sh"
```

---

## License

Orbit Plus is licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)**, preserving the license and attribution of the original Orbit project. See [LICENSE](LICENSE) for details.
