"""Validate the metadata-only catalogue (catalog/metadata.json)."""
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
METADATA_PATH = ROOT / 'catalog' / 'metadata.json'

FORBIDDEN_KEYS = {
    'url',
    'browserUrl',
    'sourceId',
    'provider',
    'filename',
    'sha256',
    'sizeBytes',
    'archivePassword',
}
FORBIDDEN_HOSTS = (
    'dlpsgame.com',
    'superpsx.com',
    'archive.org',
    'vikingfile.com',
    'vik1ngfile.site',
    'akirabox.com',
    'akirabox.to',
    '1fichier.com',
    'datanodes.to',
)
ART_KEYS = ('cover', 'coverFallback', 'hero', 'heroFallback')
CUSA_RE = re.compile(r'^CUSA\d{5}$')


def _is_forbidden_host(url):
    host = (urlparse(url).hostname or '').lower()
    if not host:
        return True
    return any(host == bad or host.endswith('.' + bad) for bad in FORBIDDEN_HOSTS)


def validate(data):
    if not isinstance(data, dict):
        raise ValueError('metadata.json must be a JSON object')
    if data.get('schemaVersion') != 1:
        raise ValueError(f"Expected schemaVersion 1, got {data.get('schemaVersion')!r}")
    if data.get('metadataOnly') is not True:
        raise ValueError('metadataOnly must be true')
    games = data.get('games')
    if not isinstance(games, list) or len(games) == 0:
        raise ValueError('games must be a non-empty list')

    for i, entry in enumerate(games):
        if not isinstance(entry, dict):
            raise ValueError(f'games[{i}] must be an object')
        bad_keys = FORBIDDEN_KEYS.intersection(entry.keys())
        if bad_keys:
            raise ValueError(f'games[{i}] contains forbidden keys: {sorted(bad_keys)}')
        title = entry.get('title')
        if not isinstance(title, str) or not title.strip():
            raise ValueError(f'games[{i}] missing non-empty title')
        platform = entry.get('platform')
        if platform not in ('ps4', 'ps5'):
            raise ValueError(f'games[{i}] invalid platform: {platform!r}')
        if 'titleId' in entry:
            tid = entry['titleId']
            if not isinstance(tid, str) or not CUSA_RE.match(tid):
                raise ValueError(f'games[{i}] invalid titleId: {tid!r}')
        layout = entry.get('artworkLayout')
        if layout not in ('wide', 'ambient'):
            raise ValueError(f'games[{i}] invalid artworkLayout: {layout!r}')
        for key in ART_KEYS:
            if key not in entry:
                continue
            url = entry[key]
            if not isinstance(url, str) or not url.startswith('https://'):
                raise ValueError(f'games[{i}].{key} must be an https:// URL: {url!r}')
            if _is_forbidden_host(url):
                raise ValueError(f'games[{i}].{key} uses a forbidden host: {url!r}')


def main():
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else METADATA_PATH
    data = json.loads(path.read_text(encoding='utf-8'))
    validate(data)
    print(f"OK: {path.name} valid ({len(data['games'])} entries, metadata-only)")


if __name__ == '__main__':
    main()
