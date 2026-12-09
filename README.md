# wglint

[![tests](https://github.com/subnetsmith/wglint/actions/workflows/ci.yml/badge.svg)](https://github.com/subnetsmith/wglint/actions/workflows/ci.yml)

Check a WireGuard config file (like `/etc/wireguard/wg0.conf`) for mistakes that break routing or weaken the tunnel.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/demo-dark.svg">
  <img alt="Terminal: wglint samples/server.conf, with its real output on the included sample" src="docs/demo-light.svg">
</picture>

## Install

```
cargo install wglint
```

No Rust? Download a ready-to-run program for Linux, Windows or macOS from [Releases](https://github.com/subnetsmith/wglint/releases/latest).

## Use

A server config with a few common copy-and-paste mistakes (`samples/server.conf`):

```
$ wglint samples/server.conf
HIGH  line 19: AllowedIPs 10.66.0.2/32 is also given to another peer (line 13); only one peer will get that traffic
HIGH  line 25: endpoint must be host:port
WARN  line 12: the same PresharedKey is used by 2 peers (lines 12, 18); give each peer its own
WARN  line 19: AllowedIPs 10.66.0.3/24 has host bits set; WireGuard routes the whole /24 (meant /32?)
WARN  line 22: peer has no AllowedIPs, so no traffic goes to it
WARN  line 24: unknown key `allowedip` in [peer] (typo?)
INFO  line 6: postup runs as root through wg-quick; make sure only root can edit this file
INFO  line 7: SaveConfig = true rewrites this file on shutdown and drops your comments and edits
INFO  line 19: AllowedIPs 10.66.0.3/24 overlaps 10.66.0.2/32 (line 13); the longer prefix wins, check that is intended
INFO  line 22: peer has no PresharedKey (an extra layer against future quantum attacks)
summary: peers: 3; 2 high, 4 warn, 4 info
```

A clean client config:

```
$ wglint samples/laptop.conf
summary: peers: 1; 0 high, 0 warn, 0 info
```

On Linux it also checks that the file is not readable by other users:

```
$ chmod 644 samples/laptop.conf && wglint samples/laptop.conf
HIGH  file: file mode is 644; group or others can read the private key (run chmod 600)
summary: peers: 1; 1 high, 0 warn, 0 info
```

Use `-` to read from stdin, or pass several files at once. The exit code is 0 when nothing
is above INFO, 1 when there is a WARN or HIGH, and 2 for a bad argument or unreadable file.

Key values are never printed, so the output is safe to paste into a bug report.

## Why it's useful

WireGuard picks the peer for each packet from `AllowedIPs`. If two peers list the same range,
one of them quietly stops getting traffic and nothing tells you why. Typos like `AllowedIP`
and a world-readable private key are easy to miss too. This tool finds them before you
restart the tunnel.

## Limits

- It reads the file only. It does not talk to the running interface (`wg show`).
- It checks the shape of keys (44 base64 characters), not that a public key matches its private key.
- It does not check that endpoints resolve or are reachable.
- File permission checks only run on Linux and macOS, not Windows.
- `PostUp`/`PostDown` commands are flagged for review, not checked.
