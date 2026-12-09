# Fivo gateway

The Fivo gateway is one small headless service that a site runs inside its own network. It is
the only holder of the site's integration engine logins and the only program that talks to
those engines. It dials out to Fivo over TLS with its own client certificate, keeps one
connection open, sends channel status, and runs commands that Fivo has signed. Nothing
connects in to it.

This repository is a one-way mirror of the gateway's source, published so that the people who
run it can read exactly what runs in their network. Releases are built here, in the open, by
`.github/workflows/release.yml`.

## Licence

The source is available to read under the [PolyForm Strict License 1.0.0](LICENSE): you may
read it and use it for noncommercial purposes, and you may not change it or distribute it.
Customers run the gateway under their contract with Linkworks Inc, which is what gives them
the right to use it in their business. This is not an open-source licence, and pull requests
are not accepted here.

## Install

Linkworks sends you two things, separately: the install line for your release, and the
SHA-256 hash of that release's installer. The line downloads the installer, compares it with
the hash, and runs it only if they match. The installer then compares every file it downloads
with the hashes written into it when the release was built.

You also get a one-time enrollment code. The installer asks for it with the input hidden. It
is never part of a command line.

### Windows (64-bit, elevated PowerShell)

```powershell
$v='gateway-v1.2.3'; $h='<the hash Linkworks sent>'; $f=Join-Path $env:TEMP "fivo-install-$v.ps1"; Invoke-WebRequest "https://github.com/robleo50/fivo-gateway/releases/download/$v/install.ps1" -OutFile $f -UseBasicParsing; if ((Get-FileHash $f -Algorithm SHA256).Hash -ne $h) { Remove-Item $f; throw 'The installer does not match the hash. Stop and tell Linkworks.' }; powershell -ExecutionPolicy Bypass -File $f -Version $v
```

It installs `fivo-gateway.exe` and the service wrapper (WinSW) to
`%ProgramFiles%\Fivo\Gateway`, keeps keys and state in `%ProgramData%\Fivo\Gateway` (SYSTEM
and Administrators only), enrolls, starts the service "Fivo Gateway" and prints
`fivo-gateway diagnose`.

Options: `-Url <https address>` (default `https://gw.fivo.io`), `-Proxy http://host:port`,
`-InstallDir <folder>`, `-From <folder>` (files already downloaded, for a host without
internet access to GitHub; the same hashes are checked).

To remove it: `uninstall.ps1` from the same release (`-RemoveState` also deletes the keys).

### Linux (root)

```sh
v=gateway-v1.2.3; h='<the hash Linkworks sent>'; curl -fsSLo fivo-install.sh "https://github.com/robleo50/fivo-gateway/releases/download/$v/install.sh" && echo "$h  fivo-install.sh" | sha256sum -c - && sudo sh fivo-install.sh --version "$v"
```

- With Docker on the host it pulls `ghcr.io/robleo50/fivo-gateway` by the digest written
  into the installer, keeps state in the volume `fivo-gateway`, and runs the container
  `fivo-gateway` with `--restart unless-stopped`.
- Without Docker it downloads `fivo-gateway-linux-x64.cjs`, checks its hash, and installs a
  systemd service that runs it as its own system user with a `0700` state folder
  (`/var/lib/fivo-gateway`). This needs Node 26 on the `PATH`. The installer never installs
  Node; it stops and says so if Node 26 is missing.

Options: `--url <https address>`, `--proxy http://host:port`, `--from <dir>` (a bundle
already downloaded; systemd path), `--uninstall` and `--uninstall --remove-state`.

### Upgrade

Run the install line of the newer release. The service is stopped, the files are replaced and
the service is started again. Keys, certificate and enrollment are kept.

## Verify a release

Every release carries `SHA256SUMS` over all of its files, and build provenance attestations
made by GitHub for each file and for the image.

```sh
sha256sum -c SHA256SUMS
gh attestation verify fivo-gateway-windows-x64.exe --repo robleo50/fivo-gateway
gh attestation verify oci://ghcr.io/robleo50/fivo-gateway@sha256:<digest> --repo robleo50/fivo-gateway
```

The image digest of a release is in its `IMAGE_DIGEST` file and inside `install.sh`. The
Windows executable is not code-signed yet; the hash check above is what ties it to this
repository. `fivo-gateway-service.exe` is [WinSW](https://github.com/winsw/winsw), unchanged
apart from its name; the release workflow checks its upstream SHA-256 before renaming it.

## What is in here

| Path                        | What                                                        |
| --------------------------- | ----------------------------------------------------------- |
| `apps/gateway`              | The gateway, its installers and its tests                   |
| `packages/protocol`         | The messages the gateway and Fivo exchange, and the signing |
| `packages/engine-connector` | The code that talks to an integration engine                |

`apps/gateway/README.md` describes how the gateway works: the link to Fivo, the checks every
command must pass, the state folder and its keys.

## Security

Report a security issue to robert@linkworksinc.com. Please do not open a public issue for
it. Say what you found and how to reproduce it; never include patient data or message
content.
