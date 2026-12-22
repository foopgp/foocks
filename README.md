# foocks

Certificate and key server for the PGP ID web of trust: HKP, verified
signatures, certificates kept while a path of certifications links them to
the server's trust roots. Meant to replace onak on keys.foopgp.org as soon
as it is ready; tried on keydev.foopgp.org first.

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

Bash completion: `foocks --bash-completion` prints it; the file installed
under `/usr/share/bash-completion/completions/` only asks foocks for it, so
it never falls behind a release.

Licence: GPL-2.0-only (`LICENSES/`).

## Serving it

foocksd speaks HTTP only. It serves HKP in clear itself, on 11371 for
`hkp://` clients such as gpg (by default `listen = *:11371`: every address,
IPv4 and IPv6; `127.0.0.1:11371` leaves it to a reverse proxy alone;
`listen += ...` adds one), with the static pages (search, PGP →
vCard, EID, the FAQ, this specification; directive `html`), and leaves HTTPS to a reverse proxy that
passes everything to it. `examples/apache2/` and `examples/nginx/` hold
such sites, installed under `/usr/share/doc/foocks/examples/`: a site on
port 80 to copy into `sites-available` and name, then `certbot --apache`
(or `--nginx`) adds HTTPS on 443. foocksd believes the `X-Forwarded-For`
of a proxy on the loopback (`trusted_proxy`), so that its rate limits see
the clients' addresses.

The store is SQLite by default (`/var/lib/foocks/foocks.db`), the fastest
and the one for a large store; it can be shared with sq (`certd:`) or gpg
(`keybox:`) instead, at a cost measured in `docs/IMPLEMENTATION.md`.

## foocks-sync

`foocks-sync` keeps a store as a foocks server serves it, following its
journal and its fingerprint tree: a GnuPG keyring of one's own, merged
with what the server serves and never less than it had (`mode = merge`, the
default), or an exact copy of the server (`mode = mirror`). One run, from a
timer:

    # ~/.config/foocks-sync/conf.d/50-mine.conf
    server = hkps://keys.foopgp.org
    store = keybox:/home/me/.gnupg/pubring.kbx

`foocks-sync --reference` lists its directives; `examples/cron/foocks-sync`
has the lines for cron. What it does goes to syslog (`journalctl -t
foocks-sync`), each entry at its level: `log_level = notice` leaves out
the certificates found unchanged.

