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

The artefacts are upstream's own release builds, not a rebuild from source,
so `debian/orig-source.sh` checks them four ways.

Three are digest checks, and they fail differently: upstream's published
`checksums.txt`, the per-asset digest the GitHub releases API reports, and a
pin committed in `debian/upstream/checksums`. A release deleted and published
again under the same tag defeats the first two and not the third.

The fourth is upstream's SLSA provenance, `<asset>.intoto.jsonl`, verified
with `cosign` since 2026-12-29. It is the only one that is not a statement
about bytes: it attests that a named workflow in upstream's own repository,
at a named tag, produced this artefact. All three digest checks pass happily
for a release an attacker published; this one does not.

Two things are worth knowing about that check.

By default it reaches `tuf-repo-cdn.sigstore.dev` for the trust root, which
is one host the build did not reach before -- measured with no network at
all, verification fails outright without it. Set `SIGSTORE_TUF_MIRROR` to a
base URL serving a copy of that repository and the public host is never
contacted; `SIGSTORE_ROOT_VERSION` and `SIGSTORE_ROOT_SHA256` pin which root
to start from. Mirroring weakens nothing, because every file is signed and a
mirror that substitutes one fails verification rather than being believed.

And the invocation deliberately omits `--new-bundle-format`, because the
archive carries `cosign` 2.6.2 on one series and 3.1.1 on the other and
neither requires the flag, so one command serves both legs.

## Building

```sh
.forgejo/build-check 26.10
```

`debian/watch` is a notifier, not a fetcher: `uscan --report --safe` says what
upstream has published, and `debian/orig-source.sh <version>` is what fetches
it.

[dt]: https://dependencytrack.org/
