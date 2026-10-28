"""
Offline IP geolocation from the DB-IP Lite databases (CC BY 4.0, attribution
shown on the dashboard). Files live in backend/geoip/ (AEGIS_GEOIP_DIR
overrides) and are fetched with tools/fetch_geoip.py. Nothing leaves the
instance: the attacker's IP is never sent to a third party.

The IP comes from the TCP connection, not from anything the attacker typed.
It locates the last hop (VPN, Tor exit, rented server), not the person.
"""

import ipaddress
import os

try:
    import maxminddb
except ImportError:  # geolocation is optional; the backend works without it
    maxminddb = None

GEOIP_DIR = os.environ.get("AEGIS_GEOIP_DIR",
                           os.path.join(os.path.dirname(os.path.abspath(__file__)), "geoip"))
FILES = {"city": "dbip-city-lite.mmdb", "asn": "dbip-asn-lite.mmdb"}

_readers = {}


def _reader(kind: str):
    """Opened once; a monthly update needs a backend restart."""
    if kind not in _readers:
        path = os.path.join(GEOIP_DIR, FILES[kind])
        try:
            _readers[kind] = maxminddb.open_database(path) if maxminddb else None
        except (OSError, ValueError):
            _readers[kind] = None
    return _readers[kind]


def _en(record, key):
    return ((record or {}).get(key) or {}).get("names", {}).get("en")


def lookup(ip: str):
    """Location for an attacker IP, or None when no database is installed
    (stored as NULL, so a later lookup can still fill it in)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not addr.is_global:
        return {"status": "private"}   # lab traffic: loopback, 10.x, 192.168.x ...
    city_db, asn_db = _reader("city"), _reader("asn")
    if city_db is None and asn_db is None:
        return None
    city = city_db.get(ip) if city_db else None
    asn = asn_db.get(ip) if asn_db else None
    if not city and not asn:
        return {"status": "unknown"}
    city, asn = city or {}, asn or {}
    subdivisions = city.get("subdivisions") or [{}]
    return {
        "status": "ok",
        "country": _en(city, "country"),
        "country_code": (city.get("country") or {}).get("iso_code"),
        "region": (subdivisions[0].get("names") or {}).get("en"),
        "city": _en(city, "city"),
        "latitude": (city.get("location") or {}).get("latitude"),
        "longitude": (city.get("location") or {}).get("longitude"),
        "asn": asn.get("autonomous_system_number"),
        "as_org": asn.get("autonomous_system_organization"),
    }
