"""Print the local observation grant fingerprint from trusted OAuth registration data."""

import argparse
import hashlib
import ipaddress
import json
import re
import sys
import urllib.parse


def fingerprint(issuer, resource, client_id, subject):
    # Administrative inputs only. Never derive an authorization grant by
    # trusting an unverified JWT or receiving any signing material here.
    for item in (issuer, resource, client_id, subject):
        if not isinstance(item, str) or not re.fullmatch(r"[!-~]{1,512}", item):
            raise ValueError
    match = re.fullmatch(r"https://([A-Za-z0-9.-]{1,253})(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~/-]*)?", issuer)
    if not match or int(match[2] or "443") > 65535:
        raise ValueError
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
           for label in match[1].split(".")):
        raise ValueError
    path = match[3] or ""
    if "//" in path or any(part in (".", "..") for part in path.split("/")):
        raise ValueError
    endpoint = urllib.parse.urlsplit(resource)
    ip = ipaddress.IPv4Address(endpoint.hostname or "")
    first = ip.packed[0]
    if not 1 <= first < 224 or (first == 127 and str(ip) != "127.0.0.1"):
        raise ValueError
    if not endpoint.port or resource != f"https://{ip}:{endpoint.port}/mcp/":
        raise ValueError
    frame = "\n".join(("kn.mcp_oauth.v1", issuer, resource, client_id, subject))
    return hashlib.sha256(frame.encode("ascii")).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("issuer", help="exact HTTPS issuer")
    parser.add_argument("resource", help="exact https://IPv4:port/mcp/ URL")
    parser.epilog = 'Supply a JSON object containing "client_id" and "sub" on stdin. Use trusted issuer records.'
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            raise ValueError
        fields = json.loads(raw.decode("utf-8"), object_pairs_hook=list)
        if (not isinstance(fields, list) or len(fields) != 2 or not all(isinstance(row, tuple) for row in fields)
                or {row[0] for row in fields} != {"client_id", "sub"}):
            raise ValueError
        data = dict(fields)
        print(fingerprint(args.issuer, args.resource, data["client_id"], data["sub"]))
    except (TypeError, ValueError, RecursionError):
        parser.error("expected canonical URLs and one visible ASCII client_id and sub in trusted JSON")


if __name__ == "__main__":
    main()
