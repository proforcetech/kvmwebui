# KVM Edge

KVM Edge is a local web UI for defining DHCP reservations, forwarding TCP and UDP ports, and routing HTTP and HTTPS hostnames to KVM guests on a Debian host. It exports a versioned bundle containing libvirt network XML, an nftables ruleset, and a Caddyfile. The Debian administrator reviews and applies that bundle.

## Run the web UI

Run this from the checkout with Python 3.10 or newer. The app uses the standard library.

```sh
python3 app.py
```

Open `http://127.0.0.1:8080` on the same machine. For a remote Debian host, forward the application port over SSH from your workstation.

```sh
ssh -N -L 127.0.0.1:8080:127.0.0.1:8080 admin@debian-host
```

The UI uses loopback access as its admin boundary. Run it as a regular user on a trusted machine and keep the administration port private. Configuration lives in `state/config.json` by default. Use `--state-dir` for a dedicated data directory and back it up to retain your revisions and settings. The bundle contains three generated files from the same saved revision.

Run the repository checks with `python3 -m unittest discover -s tests -v`.

## Configure a guest and inbound traffic

1. In **Network settings**, choose an unused libvirt network name and bridge, an unused private subnet, and a gateway inside it. Set the Debian host ingress interface and the IPv4 address assigned to it. If a router translates a public IP upstream, use the Debian host's address on that interface.
2. In **Virtual machines**, reserve an IP for each guest interface MAC. Attach that interface to the dedicated libvirt network and configure the guest to use DHCP. The network has no dynamic DHCP pool.
3. In **Port forwarding**, select a reservation and map a TCP or UDP ingress port to the guest service port. The same port number can have one TCP and one UDP mapping.
4. In **Domain routes**, map each public hostname to a reserved guest and its HTTP port. For example, `app.example.com` can use `192.168.120.10:8080` and `docs.example.com` can use `192.168.120.11:8000`, both through one public IP. Point each DNS A record at that public IP. With an upstream router, forward TCP 80 and 443 to Debian for Caddy, and forward any additional TCP or UDP ports you intend to expose. Remove stale AAAA records if the names lack working IPv6 service.
5. Open **Deployments**, inspect the generated files, and download the bundle.

Caddy terminates TLS and forwards HTTP to the guest. Plain TCP and UDP services use port forwarding. Ports 80 and 443 are reserved for Caddy while domain routes exist. The current design uses one IPv4 ingress interface and address, also used for guest egress. Test incoming ports from another machine since host-local traffic and guest hairpin NAT are outside this ruleset.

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
