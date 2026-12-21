"""Replace Debian's nmap MAC-prefix (vendor) list with nmap's current one.

Run during the Docker build. If the download fails or looks wrong, Debian's
list is kept so the build still succeeds.
"""

import shutil
import urllib.request

URL = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes"
DEST = "/usr/share/nmap/nmap-mac-prefixes"

try:
    data = urllib.request.urlopen(URL, timeout=60).read()
except Exception as e:  # noqa: BLE001 - any failure means "keep Debian's list"
    print(f"Could not download the MAC-prefix list; keeping Debian's: {e}")
else:
    if data.count(b"\n") > 30000:
        with open(DEST + ".new", "wb") as f:
            f.write(data)
        shutil.move(DEST + ".new", DEST)
        print(f"Updated {DEST} ({data.count(b'\n')} lines)")
    else:
        print("Downloaded MAC-prefix list looks wrong; keeping Debian's")
