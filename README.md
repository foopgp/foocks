# foocks

Certificate and key server for the PGP ID web of trust: HKP, verified
signatures, certificates kept while a path of certifications links them to
the server's trust roots.

Being written: [SPEC.md](SPEC.md) says what foocks does,
[docs/IMPLEMENTATION.md](docs/IMPLEMENTATION.md) how the code is cut. So far,
`sq/`: the layer over Sequoia, with its C interface `sq/foocks_sq.h`;
`src/`: the rules, the store and its backends, the configuration, the
journal, the `foocks` command and the `foocksd` server.

## Building and testing

Needs CMake, a C17 compiler, cargo, OpenSSL, zlib, SQLite
(`libsqlite3-dev`), libmicrohttpd (`libmicrohttpd-dev`), libcurl
(`libcurl4-gnutls-dev`), and the Rust
crates of Sequoia as Debian packages them (`librust-sequoia-openpgp-dev`). cargo
runs offline; point `CARGO_HOME` at a configuration that replaces crates.io
with `/usr/share/cargo/registry`.

```
cmake -S . -B build -DFOOCKS_SANITIZE=ON
cmake --build build
cd build && ctest --output-on-failure
```

The tests run the test keyring (`tests/keyring/`) through the C interface
(`sq_report`, judged by `check.py`) and through the rules (`rules_test`),
and check every answer against `tests/keyring/expected.tsv`.

`sq/fuzz/`: the fuzz target of the C interface (`cargo +nightly fuzz run sq`).

Licence: GPL-2.0-only (`LICENSES/`).
