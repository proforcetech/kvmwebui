# KVM Edge

KVM Edge is a local web UI for giving KVM guests fixed addresses, forwarding TCP and UDP ports to them, and serving many HTTPS hostnames from one public IP address. It runs on the Debian KVM host, checks its settings against what is actually on that host, and exports a versioned bundle (libvirt network XML, an nftables ruleset, and a Caddyfile) that the administrator applies. See [docs/ROADMAP.md](docs/ROADMAP.md) for planned work, including applying changes directly from the UI.

## Run the web UI

Run this from the checkout on the Debian host, with Python 3.10 or newer. KVM Edge uses only the Python standard library, so there is nothing to install.

```sh
python3 app.py
```

The UI listens on `127.0.0.1:8080` only, and never on a network interface. **Reach it from your workstation through an SSH tunnel.** The tunnel reuses your existing SSH login and keys, encrypts the session, and keeps the management UI off the network entirely:

```sh
ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 admin@debian-host
```

Then open `http://127.0.0.1:8080` on your workstation. Keep the tunnel as your normal way in. Optional LAN or public access with two-factor sign-in is planned, but it adds an exposed service to secure and maintain, so prefer the tunnel even once it exists.

Run KVM Edge as a regular user, not root. Configuration lives in `state/` by default: `state/config.json` holds the current revision and `state/revisions/` keeps the history. Use `--state-dir` for a dedicated data directory and back it up.

Run the checks with `python3 -m unittest -v`.

## What KVM Edge reads from the host

To fill in settings and spot mistakes, the UI runs read-only commands as the user who started it: `ip -j` (interfaces, addresses, and routes), `ss -tuln` (listening ports), and `virsh -r -c qemu:///system` (libvirt networks and VMs through libvirt's read-only socket, which Debian opens to local users). None of these change anything, and the UI works without them; you simply get fewer suggestions. It also looks up the DNS records of your routed hostnames using the host's resolver.

## Set up your network and VMs

1. **Get started.** On first launch, KVM Edge proposes settings: the interface with the default route and its address, plus a libvirt network name, bridge, and private subnet that don't collide with anything on the host. Review them and save. If a router forwards traffic to this host from a different public address, enter that address as the **Public IPv4 address**; it's used to check your DNS records.
2. **Add a VM.** In **Virtual machines**, choose **Add VM**. If libvirt is readable, pick the VM from the list and its name and MAC address fill in. Otherwise paste the MAC from `virsh domiflist VM`, or select **Generate** and use that MAC when you create the VM. The next free address is suggested. In the VM's settings, attach that interface to the KVM Edge network and set the guest to use DHCP. The network has no dynamic pool, so only reserved MACs get addresses.
3. **Expose a service.** On a VM's card, choose **Expose a service**:
   - **Website**: give the VM's web server its own hostname, such as `app.example.com` → port 8080 and `docs.example.com` → port 8000 on another VM. Every hostname shares the host's ports 80 and 443, and Caddy obtains HTTPS certificates automatically. Point each hostname's DNS `A` record at your public address. The Domain routes page shows whether each record is correct, and flags stray `AAAA` records.
   - **SSH, Remote Desktop, Minecraft, WireGuard, or Other port**: forward an outside TCP or UDP port to a port on the VM. A free outside port is suggested; for example, a second SSH forward gets 2223 when 2222 is taken.
4. **Watch for warnings.** Problems are flagged beside the field as you type. They include duplicate addresses, a port the host itself already listens on (such as forwarding 22 away from the host's SSH), an ingress address that isn't on the chosen interface, a subnet that overlaps an existing network, and a VM whose interface is attached to a different network. The Overview collects everything that needs attention.
5. **Export.** Open **Deployments**, preview the generated files, and download the bundle. Each save is a numbered revision with a summary of what changed. **Restore** saves an earlier configuration as a new revision.

With an upstream router, forward TCP 80 and 443 to the Debian host for Caddy, plus any ports you forward to VMs. Removing a VM also removes its port forwards and websites, after you confirm.

Caddy terminates TLS and forwards plain HTTP to the guest. Ports 80 and 443 (TCP and UDP) are reserved for Caddy while any website exists. The current design uses one IPv4 ingress interface and address, which guest egress also uses. Test incoming ports from another machine, because host-local traffic and guest hairpin NAT are outside this ruleset.

## Apply a bundle on Debian

Use a dedicated libvirt network created from this app's XML, an available bridge and subnet, and a dedicated Caddy configuration if you enable domain routing. The XML uses libvirt's `open` forwarding mode so the app's nftables table can own forwarding for that bridge. A libvirt network in `nat` mode installs its own forwarding rules and needs a different firewall integration. Keep a management session available while changing host networking.

Install the host packages on Debian. Caddy is optional for port forwarding alone.

```sh
sudo apt update
sudo apt install qemu-system-x86 libvirt-daemon-system libvirt-clients nftables
sudo apt install caddy
```

Unpack the bundle in a staging directory. Review the files, choose whether to apply Caddy, and take backups of the active network and firewall configuration. The generated nftables file replaces only the `ip kvmwebui` table. Ensure the table name is available and that other firewall chains permit the required routed traffic. Existing input policy must allow guest DHCP and any libvirt DNS traffic you use on the bridge, as well as inbound TCP 80 and 443 to the host if you use Caddy. Keep access to other host services governed by the host's input policy.

From the staging directory, run the relevant validation commands. Caddy validation is needed when deploying its routes.

```sh
virt-xml-validate network.xml network
sudo nft -c -f kvmwebui.nft
sudo caddy validate --config ./Caddyfile --adapter caddyfile
```

Enable persistent IPv4 forwarding and load the table. If the host already has a forwarding configuration, integrate the setting there. Load the nftables file before starting or attaching guests to the dedicated network.

```sh
printf '%s\n' 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/90-kvm-edge.conf
sudo sysctl --system
sudo nft -f kvmwebui.nft
```

For reboot persistence, install the file in a root-managed directory and include it in the host's persistent nftables configuration. Validate the complete combined configuration with `nft -c -f` and use the host's regular firewall startup mechanism. Arrange service startup so the firewall loads before guests that depend on it.

Define and start the dedicated libvirt network. Replace `kvm-edge` with the name entered in the UI.

```sh
sudo virsh -c qemu:///system net-define --validate network.xml
sudo virsh -c qemu:///system net-start kvm-edge
sudo virsh -c qemu:///system net-autostart kvm-edge
sudo virsh -c qemu:///system net-dhcp-leases kvm-edge
```

For DHCP or subnet changes, redefine the network and schedule a stop and start. Restarting a libvirt network interrupts guest connectivity and can require reattaching active guest interfaces or restarting those guests. Renew guest DHCP leases and verify the displayed lease address. If only port or domain rules changed, apply the corresponding artifact and leave the network running. If you change the network name or bridge, migrate the guests and retire the old network explicitly.

On a dedicated Caddy installation, install the staged file and reload the Debian service. Keep any existing Caddy routes backed up and deliberately merge them before replacing a shared configuration. Verify that Caddy can bind the selected IP and that the upstream VM HTTP service responds. When removing the last route, retire the dedicated Caddy listener or apply the empty generated routing configuration as appropriate.

```sh
sudo install -m 0644 Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Confirm an external connection to each forwarded port and request each public HTTPS hostname after DNS and certificate issuance complete. Use `nft list table ip kvmwebui`, `virsh -c qemu:///system net-dhcp-leases kvm-edge`, and `journalctl -u caddy` to diagnose discrepancies. Removing an nftables forward affects new connections. Existing tracked flows can persist until conntrack expires. To roll back, restore the previous bundle's affected files and apply them with the same component-specific steps.
