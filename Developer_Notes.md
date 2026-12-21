# Developer Notes

## Created a virtual environment for testing

Go to the repo root.

    cd ~/Development/home-net-inventory

 Tell pyenv to use the system installed version of Python. (For me, this was the brew-installed version 3.14.0.) This creates a file named .python-version with the contents of "system". This file should be committed to git.

    pyenv local system

Create a virtual environment named .venv.

    python3 -m venv .venv
    source .venv/bin/activate
    make sync

`make sync` installs the exact library versions from requirements-dev.txt, plus the app itself in editable mode. It needs [uv](https://docs.astral.sh/uv/) (`brew install uv`).

Confirm that the bottom status bar shows that the virtual environment with the correct version is displayed when editing a Python file.

Running "pip install -e ." created a home_net_inventory.egg-info directory. This directory should not be committed to git.

Tests are in the /tests folder. To configure VS Code to run tests do the following:

- Press ⌘⇧P and type "Python: Configure Tests"
- Choose:
  - pytest (pytest framework)
  - directory containing the tests: tests

## Tests

To run test from the shell. First create a virtual environment (.venv) and then run:

    pytest -q

### Coverage Reports

First install coverage, if that hasn't be done before.

    pip install coverage # if not already installed

Now run the run and view the coverage report in the shell.

    coverage run -m pytest
    coverage report -m

Or run and view the coverage report in a browser.

    coverage html
    open htmlcov/index.html

## Make

    make dev        # run the app locally with scanning off (see below)
    make test       # run the tests
    make cov        # coverage summary in the shell
    make cov-html   # coverage report in htmlcov/

## Running locally

    make dev

Then open http://localhost:8000/ui/devices. Press Ctrl+C to stop.

This uses data/inventory.db (git-ignored) and turns off scanning, so the Mac doesn't scan the network every time the server reloads. The server restarts automatically when a Python file changes; for template changes, just reload the page. To get current prod data, copy inventory.db from the VM's ~/home-net-inventory/data/ into data/.

## Dependencies and upgrades

Library versions are pinned in two lock files, both generated from pyproject.toml for Python 3.14 (the Docker image's version):

- requirements.txt: runtime libraries. The Docker image installs exactly these.
- requirements-dev.txt: the same versions, plus test tools. `make sync` installs these into .venv.

Don't edit the lock files by hand.

To upgrade everything to the latest versions:

    make upgrade    # updates both lock files and syncs .venv
    make test
    git add requirements*.txt && git commit -m "Upgrade dependencies"
    git push

Then run `./update` on the VM. The container is rebuilt with the same versions you tested.

If you add or change a dependency in pyproject.toml, run `make lock` (or `make upgrade`) and commit the lock files with it.

## Vendor data

- MAC vendors: the Docker build replaces Debian's old nmap MAC-prefix list with nmap's current one (docker/update_mac_prefixes.py). The app also looks up vendors nmap didn't report (app/vendors.py). Locally it uses Homebrew's nmap list.
- Matter vendor IDs: app/data/matter_vendors.json comes from the CSA's public registry (DCL). Refresh it occasionally with `make matter-vendors` and commit the result.

## Service fingerprinting

Each scan probes the devices it sees on a short list of well-known management ports
(`PORTS` in `app/fingerprint.py`: SSH, HTTP/S, Proxmox 8006, Home Assistant 8123, ...). It records:

- the SSH banner;
- the HTTP `Server` header and page title (only the first page, following same-host redirects);
- the TLS certificate's subject and issuer.

`identify()` turns that into names like "Proxmox VE (node f3)". The rules run when a page is
shown, so new rules apply to old fingerprints without probing again.

- New devices are probed in the scan that finds them; others once every
  `INVENTORY_FINGERPRINT_INTERVAL_HOURS` (default 24).
- Turn it off with `INVENTORY_FINGERPRINT=false`.
- "Probe now" on a device's page probes it immediately.
- `make dev` scans nothing (empty CIDRs), so it never probes.
- Tests stub `probe_hosts` (see `tests/conftest.py`), so they never touch the network.

### Home Assistant and virtual machines

- **Home Assistant:** `app/homeassistant.py` recognizes a Home Assistant host from its `_home-assistant`
  announcement. Add-ons announce under container hostnames (`<8 hex>-<slug>`, `core-<slug>`); those
  reveal the installed add-ons and are never used as the device's name.
- **Add-on ports:** on Home Assistant hosts the fingerprint step also checks `ADDON_PORTS`
  (MQTT, NUT, Wyoming, ...). On Home Assistant OS most add-on ports aren't exposed to the LAN, so
  usually only a few show up.
- **Virtual machines:** `vendors.virtual_platform()` recognizes hypervisor MAC prefixes (Proxmox VE's
  BC:24:11, QEMU, VMware, ...). When exactly one Proxmox VE node has been fingerprinted, its VMs are
  shown as "likely on <node>".
