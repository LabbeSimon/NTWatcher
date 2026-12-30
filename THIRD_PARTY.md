# Third-party code

NTWatcher has no dependency outside the Go standard library: `go.mod` lists no
module, and nothing third-party is vendored or redistributed in this
repository.

## What a build pulls in

| Item | Use | Licence |
|---|---|---|
| [Go](https://go.dev/) toolchain and standard library, 1.24 or later | Compiled into the binaries | BSD-3-Clause |

## Used by the tests only

| Item | Use | Licence |
|---|---|---|
| [softflowd](https://github.com/irino/softflowd) | Real exporter for the interoperability check in `test/interop/softflowd`; installed from Debian inside the test container, never shipped | BSD-2-Clause |
| [Debian](https://www.debian.org/) `trixie-slim` base image, with `curl`, `busybox`, `iputils-ping`, `netcat-openbsd` | Test container | Various free licences, see each package |

## Algorithms

The detectors implement published methods from their descriptions in the
literature; no code was copied from another project. The papers are listed in
[docs/MATH.md](docs/MATH.md#references).
