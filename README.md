# nesh

[![crates.io version](https://img.shields.io/crates/v/nesh.svg?label=crates.io)](https://crates.io/crates/nesh)
[![Latest GitHub release](https://img.shields.io/github/v/release/shellrow/nesh.svg?label=GitHub%20Release)](https://github.com/shellrow/nesh/releases/latest)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

nesh is a command-line tool for inspecting and changing the local network on Linux, Windows, macOS, FreeBSD, NetBSD and OpenBSD. It uses the operating system's networking APIs. Run `nesh capabilities` to see which operations the current host and providers support.

## Installation

Install the latest release on Linux (x86-64, glibc) or macOS (Apple Silicon or Intel) with:

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/shellrow/nesh/releases/latest/download/nesh-installer.sh | sh
```

On Windows x64, run this in PowerShell:

```powershell
irm https://github.com/shellrow/nesh/releases/latest/download/nesh-installer.ps1 | iex
```

On FreeBSD, NetBSD and OpenBSD, build from source as described below.

## Build

Use Rust 1.94 or newer and a native C toolchain. Windows builds use the MSVC target and Windows SDK.

```sh
cargo build --release --locked
```

The executable is `target/release/nesh` (`nesh.exe` on Windows).

## Examples

```sh
nesh interface list
nesh interface list --table
nesh interface default
nesh address list -6
nesh route get 127.0.0.1
nesh socket list --protocol tcp --state listen
nesh dns show
nesh --json stats watch --interval 500 --count 3
```

Use an interface name from `interface list` to preview a change. This example shows the current MTU, intended value and application steps for an interface named `lab0`.

```sh
nesh interface set lab0 --mtu 1400 --dry-run
```

Omit `--dry-run` to apply the change with your current privileges. Interface, address, route and neighbor changes affect live state. DNS persistence depends on the provider.

## Machine output

`--json` writes one object to standard output per result. Streaming commands write one object per line. Diagnostics go to standard error. Counters and sequence numbers are decimal strings.

Use `nesh help` to list commands or `nesh help route replace` for an operation's options. See the [CLI reference](docs/cli.md), [JSON schema](schema/v1/contract.json), [platform notes](docs/providers.md) and [testing guide](docs/testing.md).

## License

Available under the [MIT license](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE).
