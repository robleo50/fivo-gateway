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

### What it needs

- **Windows:** 64-bit Windows 10 (version 1607) or Windows Server 2016, or newer, with Windows
  PowerShell 5.1. Older Windows (Windows 7, Server 2008 R2, Server 2012) cannot run it: the
  install line and the installer both stop with a plain message.
- **Linux:** a 64-bit host with Docker, or with systemd and Node 26.
- **Where:** the gateway does not have to run on the engine's own machine. Any machine of the
  kinds above that reaches the engine over the site's network, and reaches Fivo outbound over
  TLS, works. If the engine's host is too old, install the gateway on another machine.

### The install line

Linkworks gives you one copy-ready line for your system, from the Gateways screen of Fivo. It
is complete: it starts with your one-time enrollment code and carries the release and the
SHA-256 hash of that release's installer, so nothing is typed after pasting it. The line
downloads the installer, compares it with the hash, and runs it only if they match. The
installer then compares every file it downloads with the hashes written into it when the
release was built.

The code works once and expires (24 hours unless Linkworks says otherwise). It reaches the
installer on standard input and is never an argument of a process, so it does not show in
the process list. It can stay in that shell's history: it is useless after its one use.

If the installer is run without a code piped in, it asks for the code with the input hidden.
Paste the code alone; a pasted `fivo-gateway enroll <code>` is also understood.

### Windows (PowerShell, Run as administrator)

The line has this shape (yours comes filled in):

```powershell
$code='<one-time code>'; if ($PSVersionTable.PSVersion.Major -lt 5) { throw 'Needs Windows PowerShell 5.1 or newer (Windows 10 / Server 2016 or newer). Install the gateway on another machine that reaches the engine.' }; cd $env:TEMP; $v='gateway-v1.2.3'; $h='<SHA-256 of install.ps1>'; $f=Join-Path $env:TEMP "fivo-install-$v.ps1"; Invoke-WebRequest "https://github.com/robleo50/fivo-gateway/releases/download/$v/install.ps1" -OutFile $f -UseBasicParsing; if ((Get-FileHash $f -Algorithm SHA256).Hash -ne $h) { Remove-Item $f; throw 'The installer does not match the hash.' }; $code | powershell -ExecutionPolicy Bypass -File $f -Version $v; Remove-Variable code
```

It installs `fivo-gateway.exe` and the service wrapper (WinSW) to
`%ProgramFiles%\Fivo\Gateway`, keeps keys and state in `%ProgramData%\Fivo\Gateway` (SYSTEM
and Administrators only), enrolls, starts the service "Fivo Gateway" and prints
`fivo-gateway diagnose`.

Options: `-Url <https address>` (default `https://gw.fivo.io`), `-Proxy http://host:port`,
`-InstallDir <folder>`, `-From <folder>` (files already downloaded, for a host without
internet access to GitHub; the same hashes are checked).

To remove it: `uninstall.ps1` from the same release (`-RemoveState` also deletes the keys).

### Linux (as root)

The line has this shape (yours comes filled in):

```sh
code='<one-time code>'; v='gateway-v1.2.3'; h='<SHA-256 of install.sh>'; cd /tmp && curl -fsSLo fivo-install.sh "https://github.com/robleo50/fivo-gateway/releases/download/$v/install.sh" && echo "$h  fivo-install.sh" | sha256sum -c - && printf '%s\n' "$code" | sh fivo-install.sh --version "$v"; unset code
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

Run the newer release's installer the same way (Linkworks sends the line; an upgrade needs no
enrollment code). The service is stopped, the files are replaced and the service is started
again. Keys, certificate and enrollment are kept.

## Is there a gateway on this machine?

Every release carries two read-only scripts, `fivo-gateway-check.ps1` (Windows PowerShell
5.1) and `fivo-gateway-check.sh` (POSIX sh). Each prints which Fivo gateway, if any, is on
the machine it runs on: its id and its Fivo address, whether it is running, and what it was
found by (service, container, systemd unit, folders). It changes nothing, uses no network
and always exits 0. From the state folder it reads `identity.json` only, and prints the
gateway id and the Fivo address from it; it never opens a key, the configuration, the queue
or the log. The Gateways screen of Fivo offers a copy-ready, hash-checked line for each
under "Check a machine". Run it as administrator or root so the state folder can be read.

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
