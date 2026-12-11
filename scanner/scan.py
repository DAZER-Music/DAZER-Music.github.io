"""Wöchentlicher Scan: neue Hardstyle/Rawstyle-Videos der letzten 7 Tage.

Liest nur öffentliche Daten (YouTube Data API, API-Key). Schreibt swipe/tracks.json.
Optional: sucht passende Spotify-Tracks (Client-Credentials, nur lesen).
Env: YOUTUBE_API_KEY (Pflicht), SPOTIFY_CLIENT_ID + SPOTIFY_CLIENT_SECRET (optional).
"""
import base64, datetime as dt, json, os, re, sys, urllib.parse, urllib.request, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DAYS = int(os.environ.get("SCAN_DAYS", "7"))
KEY = os.environ["YOUTUBE_API_KEY"]
SKIP = re.compile(r"aftermovie|after movie|live ?set|full set|liveset|podcast|trailer|teaser|"
                  r"mix ?\d|mixtape|yearmix|continuous|#shorts|livestream|vlog|interview|"
                  r"line-?up|announcement|tickets|documentary", re.I)


def get(url, params=None, headers=None):
    if params:
        url += "?" + urllib.parse.urlencode(params)
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {})) as r:
        return json.load(r)


def yt(path, **params):
    return get("https://www.googleapis.com/youtube/v3/" + path, {**params, "key": KEY})


def seconds(iso):
    m = re.fullmatch(r"P(?:\d+D)?T?(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?", iso or "")
    return 0 if not m else sum(int(v or 0) * f for v, f in zip(m.groups(), (3600, 60, 1)))


def scan():
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=DAYS)
    channels = json.loads((ROOT / "scanner/channels.json").read_text())["channels"]
    ids = {}
    for name, cid in channels.items():
        try:
            d = yt("playlistItems", part="contentDetails", playlistId="UU" + cid[2:], maxResults=50)
        except urllib.error.HTTPError as e:
            print(f"! {name}: {e.code}", file=sys.stderr)
            continue
        for it in d.get("items", []):
            pub = it["contentDetails"].get("videoPublishedAt")
            if pub and dt.datetime.fromisoformat(pub.replace("Z", "+00:00")) >= since:
                ids[it["contentDetails"]["videoId"]] = name
    tracks = []
    vids = list(ids)
    for i in range(0, len(vids), 50):
        d = yt("videos", part="snippet,statistics,contentDetails", id=",".join(vids[i:i + 50]))
        for v in d["items"]:
            sn, secs = v["snippet"], seconds(v["contentDetails"]["duration"])
            if not 90 <= secs <= 480 or SKIP.search(sn["title"]):
                continue
            tracks.append({
                "id": v["id"], "title": sn["title"], "channel": sn["channelTitle"],
                "published": sn["publishedAt"], "views": int(v["statistics"].get("viewCount", 0)),
                "duration": secs,
            })
    tracks.sort(key=lambda t: t["views"], reverse=True)
    return tracks


def spotify_match(tracks):
    cid, sec = os.environ.get("SPOTIFY_CLIENT_ID"), os.environ.get("SPOTIFY_CLIENT_SECRET")
    if not (cid and sec):
        return
    req = urllib.request.Request("https://accounts.spotify.com/api/token", b"grant_type=client_credentials",
                                 {"Authorization": "Basic " + base64.b64encode(f"{cid}:{sec}".encode()).decode()})
    try:
        tok = json.load(urllib.request.urlopen(req))["access_token"]
    except Exception as e:
        print("! Spotify nicht erreichbar:", e, file=sys.stderr)
        return
    for t in tracks:
        q = re.sub(r"\[.*?\]|\((?!.*(edit|remix|mix)).*?\)|official.*|videoclip|video|lyrics?|hq|4k", "",
                   t["title"], flags=re.I)
        q = re.sub(r"[|｜#].*", "", q).replace("&amp;", "&").strip(" -")
        try:
            d = get("https://api.spotify.com/v1/search", {"q": q, "type": "track", "limit": 1},
                    {"Authorization": "Bearer " + tok})
            items = d["tracks"]["items"]
            if items:
                s = items[0]
                t["spotify"] = {"uri": s["uri"], "name": s["name"],
                                "artists": ", ".join(a["name"] for a in s["artists"]),
                                "url": s["external_urls"]["spotify"]}
        except Exception as e:
            print("! Spotify-Suche:", q, e, file=sys.stderr)


ITER = 600_000


def encrypt(obj, pin):
    """AES-256-GCM mit Schlüssel aus PBKDF2-SHA256(PIN). Gegenstück: swipe/index.html unlock()."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    # Salt bleibt über Scans gleich, damit die App nach einem Scan ohne neue PIN-Eingabe weiterläuft
    # (neuer zufälliger IV pro Verschlüsselung). Bei PIN-Wechsel vault.json löschen -> neues Salt.
    old = ROOT / "swipe/vault.json"
    salt = base64.b64decode(json.loads(old.read_text())["salt"]) if old.exists() else os.urandom(16)
    iv = os.urandom(12)
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(pin.encode())
    ct = AESGCM(key).encrypt(iv, json.dumps(obj, ensure_ascii=False).encode(), None)
    b = lambda x: base64.b64encode(x).decode()
    return {"v": 1, "iter": ITER, "salt": b(salt), "iv": b(iv), "data": b(ct)}


if __name__ == "__main__":
    tracks = scan()
    spotify_match(tracks)
    out = {"generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "days": DAYS,
           "tracks": tracks}
    pin = os.environ.get("DAZER_PIN")
    if not pin:
        (ROOT / "tracks.local.json").write_text(json.dumps(out, ensure_ascii=False, indent=1))
        sys.exit(f"{len(tracks)} Tracks -> tracks.local.json (kein DAZER_PIN gesetzt, nichts veröffentlicht)")
    # Alles Kontobezogene kommt nur verschlüsselt ins Repo.
    out["config"] = {k: os.environ[e].strip() for k, e in {
        "spotifyClientId": "SPOTIFY_CLIENT_ID", "googleClientId": "GOOGLE_WEB_CLIENT_ID",
        "spotifyPlaylist": "SPOTIFY_PLAYLIST_ID", "youtubePlaylist": "YOUTUBE_PLAYLIST_ID"}.items()}
    (ROOT / "swipe/vault.json").write_text(json.dumps(encrypt(out, pin)))
    print(f"{len(tracks)} Tracks -> swipe/vault.json (verschlüsselt)")
