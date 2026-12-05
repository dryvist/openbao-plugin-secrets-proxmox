---
type: guide
title: Build and test
description: Build the plugin and run its local test suites.
tags: [openbao, proxmox, testing]
timestamp: 2026-12-05T06:55:00Z
---

Enter the repository's development shell, then use the standard Go commands:

```sh
nix develop
go build ./cmd/openbao-plugin-secrets-proxmox
go test -race ./...
BAO_TEST_BINARY=bao go test -race -run TestOpenBaoMounts -v .
```

The dependency baseline is Go 1.27, OpenBao SDK/API v2.7.1, and
`github.com/luthermonson/go-proxmox` v0.8.2. The tests cover privilege
separation, ACLs, renewal limits, cleanup retries, provisioning recovery,
management-token replacement, scheduled static rotation, and
management-secret omission. The opt-in OpenBao test builds and registers
the plugin in an isolated, loopback-only development server. It exercises
issuance, renewal, revocation, automatic expiry, parent-token revocation, and
static credential reads and replacement, and two independent mounts against
TLS fixtures. These checks do not establish
live Proxmox behavior.
