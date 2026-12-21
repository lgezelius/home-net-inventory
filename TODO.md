# To do

## Proxmox VE API: exact guest details

A scan can only tell that a BC:24:11 MAC belongs to a Proxmox VE guest. It can't
tell VMs from containers, which node a guest runs on, or which guest it is.

- Read the API with a read-only token (role `PVEAuditor`), passed in as environment variables
  (`INVENTORY_PROXMOX_URL`, `INVENTORY_PROXMOX_TOKEN`).
- `GET /api2/json/cluster/resources?type=vm` lists every guest: type (`qemu` VM / `lxc` container),
  VMID, name, node and status.
- Each guest's network cards and MACs come from `GET /nodes/{node}/{qemu|lxc}/{vmid}/config`
  (`net0: virtio=BC:24:11:...`).
- Match MACs to devices, and show e.g. "Container 105 'homepage' on f3, running" in place of the
  "Proxmox VE guest (VM or container)" guess. Stopped guests show up too.
- Call it once per scan. Leave it off when no token is configured.

## APIs to consider

Ideas only, not commitments. Each reads from a device or service already on the network.

1. **Home Assistant device registry:** a long-lived token, used read-only.
   - Its device registry lists each device's manufacturer, model, name and area, and for many
     network devices their MAC addresses.
   - That gives real names and rooms for devices that announce little or nothing: Tapo/Kasa plugs,
     the Rachio, the Roborocks, and cloud-connected devices.
2. **OpenWrt router:** a read-only `rpcd` user.
   - DHCP leases give every device's hostname, including devices that ignore ping.
   - The Wi-Fi client list shows exactly which devices are on Wi-Fi versus Ethernet, with band,
     signal and access point.
3. **Pi-hole:** an app password.
   - Per-client DNS activity: the last query time is a presence signal, and the domains a device
     looks up help identify it (e.g. a Kindle).
4. **HP printer:** no login needed.
   - The embedded web server's status pages give the serial number, firmware and ink levels.
5. **Kasa/Tapo plugs:** they hold the names set in the TP-Link app.
   - Newer firmware needs TP-Link account credentials for local access, which makes this less
     attractive.
6. **SmartThings:** names that exist only in the SmartThings cloud.
   - The hub announces only its IDs on the LAN. Its name ("Home Hub") and the names of the
     Zigbee/Z-Wave devices behind it are only in the cloud API (`api.smartthings.com`), which also
     gives firmware, IP and MAC.
   - It's a cloud call to Samsung and needs a token. Personal access tokens created since late 2024
     may expire after 24 hours, and long-term access needs an OAuth app. Check this before deciding.
   - Home Assistant's device registry (1) may already have the hub as "Home Hub" through its
     SmartThings integration. If so, that covers this without a SmartThings token.
7. **Netgear Orbi:** attached-device list with wired/wireless and which satellite.
   - Needs the admin password, and OpenWrt (2) covers the same ground. Lowest priority.

## Deferred

- **Randomized-MAC matching:** suggest merges for devices whose private address rotated, as weaker,
  clearly labelled suggestions in the existing merge review. Never merge automatically.
