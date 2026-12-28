# dependency-track-debian

Debian packaging for [Dependency-Track][dt], the component analysis platform
this estate uploads its bills of material to. It produces two packages:

| package                      | what it installs                        |
| ---------------------------- | --------------------------------------- |
| `dependency-track-apiserver` | the server jar and its 237 library jars |
| `dependency-track-frontend`  | the application, as static files        |

Upstream publishes container images, a server distribution and a frontend
bundle, but no packages. This repository repackages the latter two.

## What it does not ship, and why

No service unit, no account, no `nginx` configuration and no
`static/config.json`. Those are configuration rather than software: which
database the server talks to, which identity provider signs people in, and
what the service is allowed to reach all differ per host, and this estate
keeps them in an Ansible role. A packaged `config.json` would be worse than
absent, because a file inside a package's own directory is not a `conffile` --
an upgrade would restore the default over the real one with no prompt and no
diff.

## How the bytes are trusted

The artefacts are upstream's own release builds, not a rebuild from source.
`debian/orig-source.sh` therefore checks them three ways: against upstream's
published `checksums.txt`, against the per-asset digest the GitHub releases
API reports, and against a pin committed in `debian/upstream/checksums`. The
three fail differently: a release deleted and published again under the same
tag defeats the first two and not the third.

Upstream also publishes SLSA provenance, `<asset>.intoto.jsonl`, signed
through `Sigstore`. That is stronger than all three, and it is **not** checked
here: verifying it needs `slsa-verifier` or `cosign`, neither of which is in
the archive for the series this builds on. Packaging a verifier first is
worth doing.

## Building

```sh
.forgejo/build-check 26.10
```

`debian/watch` is a notifier, not a fetcher: `uscan --report --safe` says what
upstream has published, and `debian/orig-source.sh <version>` is what fetches
it.

[dt]: https://dependencytrack.org/
