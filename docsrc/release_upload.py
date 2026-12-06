# -*- coding: utf-8 -*-
"""把 dist/ 下的四个产物上传到 v1.2 Release（token 不打印）。"""
import json
import mimetypes
import os
import re
import urllib.request

creds = os.path.join(os.path.expanduser("~"), ".git-credentials")
token = None
if os.path.exists(creds):
    m = re.search(r"https://[^:]+:([^@]+)@github\.com",
                  open(creds, encoding="utf-8", errors="ignore").read())
    if m:
        token = m.group(1)
token = token or os.environ.get("GITHUB_TOKEN", "")
if not token:
    raise SystemExit("no token")

AUTH = {"Authorization": "Bearer " + token,
        "Accept": "application/vnd.github+json",
        "User-Agent": "netdpi-release"}

req = urllib.request.Request("https://api.github.com/repos/nfysx/netdpi/releases/tags/v1.2",
                             headers=AUTH)
rel = json.loads(urllib.request.urlopen(req).read())
upload_url = rel["upload_url"].split("{")[0]

files = [
    "dist/NetDPI-1.2-windows-x64.zip",
    "dist/NetDPI-1.2-linux-x64.tar.gz",
    "dist/NetDPI-1.2-source.zip",
    "dist/SHA256SUMS.txt",
]
for path in files:
    name = os.path.basename(path)
    data = open(path, "rb").read()
    mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
    r = urllib.request.Request(
        upload_url + "?name=" + urllib.parse.quote(name),
        data=data,
        headers=dict(AUTH, **{"Content-Type": mime, "Content-Length": str(len(data))}),
        method="POST",
    )
    try:
        resp = json.loads(urllib.request.urlopen(r).read())
        print("uploaded:", resp["name"], resp["size"], "bytes")
    except urllib.error.HTTPError as e:
        print("FAILED:", name, e.code, e.read().decode("utf-8")[:200])
