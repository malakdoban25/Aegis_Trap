"""
Download the free DB-IP Lite databases used for geolocation (CC BY 4.0):

    python tools/fetch_geoip.py

Saves backend/geoip/dbip-city-lite.mmdb (~127 MB) and dbip-asn-lite.mmdb
(~10 MB); about 65 MB is downloaded. DB-IP publishes a new release monthly;
run this again to update, then restart the backend.
"""

import datetime
import gzip
import os
import shutil
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

import geo  # noqa: E402

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"


def _months():
    """This month's release, or last month's if this one isn't out yet."""
    today = datetime.date.today()
    last = today.replace(day=1) - datetime.timedelta(days=1)
    return [f"{today:%Y-%m}", f"{last:%Y-%m}"]


def fetch(kind: str) -> None:
    target = os.path.join(geo.GEOIP_DIR, geo.FILES[kind])
    for month in _months():
        # The server answers 403 to Python's default User-Agent.
        req = urllib.request.Request(URL.format(kind=kind, month=month),
                                     headers={"User-Agent": "aegis-trap-fetch-geoip/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp, \
                 gzip.GzipFile(fileobj=resp) as gz, open(target + ".part", "wb") as out:
                shutil.copyfileobj(gz, out)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise
        os.replace(target + ".part", target)  # the old file stays until the new one is complete
        print(f"{kind}: {month} release, {os.path.getsize(target) / 1e6:.0f} MB -> {target}")
        return
    sys.exit(f"{kind}: no release found for {', '.join(_months())}")


def main() -> None:
    os.makedirs(geo.GEOIP_DIR, exist_ok=True)
    for kind in geo.FILES:
        fetch(kind)


if __name__ == "__main__":
    main()
