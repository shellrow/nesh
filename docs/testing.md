# Testing

From a checkout, run the Rust tests with the toolchain and C compiler described in the [README](../README.md).

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked
```

The CLI tests inspect local state and open loopback sockets. To check machine output against the [JSON schema](../schema/v1/contract.json), install `jsonschema==4.25.1` in a Python environment and run the schema test.

```sh
cargo build --locked
python3 tests/schema.py target/debug/nesh
```

On Windows, use `python` and `target/debug/nesh.exe`. CI runs these checks on Ubuntu, Windows and macOS. It also checks the locked dependencies for advisories and audits process creation in the native network providers.

## Network configuration tests

The integration tests in `tests/native/` exercise changes to interfaces, addresses, routes, neighbors and DNS. Run them in a disposable guest. Some tests temporarily change system resolver state or install a test network adapter. Build the CLI and its test helpers together in the checkout.

```sh
cargo build --locked --workspace
```

Choose the script for the operation and OS under test. For the interface, address and route tests, use one of the following commands from the checkout root.

| Guest | Command |
| --- | --- |
| Ubuntu with iproute2 and util-linux | `sudo unshare -mn python3 tests/native/linux-roundtrip.py "$PWD/target/debug/nesh"` |
| FreeBSD, NetBSD or OpenBSD | `doas sh tests/native/bsd-roundtrip.sh "$PWD/target/debug/nesh"` |
| macOS on Apple Virtualization | `sudo sh tests/native/bsd-roundtrip.sh "$PWD/target/debug/nesh"` |
| Windows in an elevated PowerShell | `./tests/native/windows-roundtrip.ps1 -Binary ./target/debug/nesh.exe` |

For the separate Windows neighbor test, pass `-Configuration` to `windows-learned.ps1` with the path to a JSON file containing the test adapter's `adapter_guid` and the peer's `ipv4`, `ipv6`, `ipv6_prefix_length` and `link_address`. The peer must be directly reachable over the test adapter.

The BSD route-message decoder test uses native headers and runs without administrator privileges on macOS and the BSDs.

```sh
cargo test --locked bounded_route_decoder_replay
```

The macOS DNS fault fixture uses the nesh library test executable built by `cargo test --lib --no-run`. Pass its path as the fifth argument to `tests/native/macos-dns.sh`. The script creates a disposable service and exercises commit, apply and compensation using the production Rust transaction.
