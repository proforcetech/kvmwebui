# noVNC, vendored

KVM Edge's browser console uses [noVNC](https://github.com/novnc/noVNC) to show a
VM's screen. This directory holds noVNC's core library, unchanged, from release
**v1.7.0**. It is the only third-party code in KVM Edge.

- `core/`: noVNC's core library, licensed under the MPL 2.0 (`docs/LICENSE.MPL-2.0`).
  `core/crypto/des.js` carries its own BSD-style licence in its header.
- `vendor/pako/`: the zlib port noVNC ships with, under the MIT licence (`vendor/pako/LICENSE`).
- `LICENSE.txt` and `AUTHORS`: noVNC's licence summary and authors.

KVM Edge serves only the `.js` files here, by their exact paths. noVNC's own web
app (`app/`, `vnc.html`) isn't included: KVM Edge has its own console page.

## Where it came from

```
https://github.com/novnc/noVNC/archive/refs/tags/v1.7.0.tar.gz
sha256 b1003a11b6e6e8d8f7f5e5586daae7f8ca651d8aee0aa155ff9ac841c48f52c6
```

To check this copy against the release, or to move to a newer one:

```sh
curl -sSLo novnc.tar.gz https://github.com/novnc/noVNC/archive/refs/tags/v1.7.0.tar.gz
sha256sum novnc.tar.gz
mkdir novnc && tar -xzf novnc.tar.gz -C novnc --strip-components=1
diff -r novnc/core static/vendor/novnc/core
diff -r novnc/vendor/pako/lib static/vendor/novnc/vendor/pako/lib
```
