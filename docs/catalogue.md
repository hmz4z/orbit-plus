# Catalogue & Custom Sources

Orbit Store ships **no** download links or bundled game catalogue. Instead, it uses a bring-your-own-source model paired with a metadata-only index (`catalog/metadata.json`) used solely to enrich titles, artwork, and metadata for items supplied by the user's own sources.

## Metadata Index (`catalog/metadata.json`)

- Contains metadata entries only (no download URLs, no provider mirrors, no archive passwords).
- Validated by `tools/check_metadata.py` (`npm run catalog:check`), which rejects any prohibited URLs or legacy source references.
- Embedded in compressed form into `build/generated/catalog.h` by `tools/embed.py` during the build.
- Because there is no built-in remote catalogue feed, `orbit.custom_sources_only` defaults to `true` and users add their own sources or direct links inside the app.

## Custom Sources & Direct Links

Users can provide content through:

1. **Custom source feeds** (`.gssource` or JSON feeds added by HTTPS URL, USB drive, or upload from the web UI).
2. **Direct links** (`POST /api/v1/links`), up to 20 URLs per batch, supporting:
   - **Direct install on PS4** (streams compatible PS4 PKG links straight through BGFT without saving a local copy).
   - **Download & install** (saves to internal or USB storage, extracts `.zip`/`.7z`/`.rar` archives, and auto-installs in order: GAME, UPDATE, other files, then DLC).
   - Mixed batches submitted with Direct install enabled automatically route non-streamable archives (such as `.zip`, `.7z`, `.rar`) to **Download & install** instead of blocking the batch.

## Archive Passwords

Orbit Store contains no hardcoded archive passwords. If an archive requires a password, the user can supply a per-download password override in **Downloads** (`POST /api/v1/downloads/:id/archive-password`, 1–128 UTF-8 bytes without control characters). Overrides are stored only in private queue state and excluded from API responses and diagnostics.

## Validation

```sh
npm run catalog:check
```
