# apps/gateway

The engine gateway: one small headless service per customer network. It is the only holder
of engine credentials and the only code that talks to an engine. It dials out to Fivo, keeps
one connection open, polls its engines and sends only what changed, and runs signed commands
from Fivo. Nothing connects in to it. Design: `docs/design/m4-engine-gateway.md`.

This is slice 4a: the gateway side, tested against a fake hub and a fake Mirth
(`test/helpers/fake-hub.ts`, `packages/engine-connector/test/helpers/fake-engine.ts`). The
api side (enrollment route, CA, hub) is slice 4b.

## What it does

- **Link** (`src/link.ts`): a WebSocket to `wss://<fivo>/gateway` with the gateway's client
  certificate. If the WebSocket cannot be opened (a proxy blocks it), it falls back to
  long-poll over HTTPS (`POST /gateway/poll`, held up to 25 s by the hub, and
  `POST /gateway/send`) and tries the WebSocket again every 10 minutes. Reconnect backoff
  with jitter from 1 s to 60 s. A heartbeat every 15 s; three missed heartbeats close the
  connection.
- **Proof of possession**: the hub's first message carries a nonce; the gateway signs it with
  the private key of its certificate. The link is up once the proof has been handed to the
  hub. What the hub sends between its `hello` and that moment is kept (up to 64 messages)
  and handled in order as soon as the link is up, never dropped: over long-poll the signed
  config can come back on the poll connection before the POST that carried the proof has
  returned. Right after that the gateway sends one `heartbeat`, so the hub knows at once
  that this side is up; the hub holds commands until it has heard from the gateway.
- **Clock**: every `hello` and `heartbeat` carries the hub's time. Deadlines are checked in
  hub time, so a wrong clock at a site cannot run a command late.
- **Config** (`src/gateway.ts`): engines, intervals and sealed credentials arrive signed. The
  gateway checks the signature against the key pinned at enrollment, refuses a config for
  another gateway or with a lower `seq`, and keeps the config on disk with its signature. On
  start it checks the stored config again and polls with it while the link is down.
- **Poller** (`src/poller.ts`): per engine, every 60 s (from the config), the two bulk calls
  (statuses and statistics). A `delta` carries only the changed and removed channels and,
  since 2026-12-15, the engine's health on every poll (a poll that found nothing changed
  sends a `delta` with the health and no channels, which is never queued or logged). A full
  `snapshot` goes out on every connect and when the hub asks (`error` with code
  `sequence_gap`).
- **Commands** (`src/commands.ts`): a command runs only if every check below holds, in this
  order. Otherwise the result is `refused` with the reason.

  | Check                                               | Reason              |
  | --------------------------------------------------- | ------------------- |
  | Ed25519 signature under the pinned key              | `bad_signature`     |
  | Body has the command shape                          | `malformed`         |
  | `org_id` is this gateway's                          | `wrong_org`         |
  | `gateway_id` is this gateway's                      | `wrong_gateway`     |
  | `engine_id` is in the config                        | `unknown_engine`    |
  | `deadline` not passed, in hub time                  | `deadline_passed`   |
  | `id` not seen before (kept on disk to its deadline) | `replayed`          |
  | `tool` on the allowlist                             | `tool_not_allowed`  |
  | For a control: `controls_enabled` for that engine   | `controls_disabled` |
  | For a control: `args.channel_id` is a channel id    | `bad_args`          |

  Tools: `engine.read_status`, and `channel.start`, `stop`, `pause`, `resume`, `deploy`,
  `redeploy`, `undeploy`. Controls are off for every engine unless the config turns them on.
  A control is sent once and never retried. After it, the channel's status is read again
  every 2 s until the expected state or the deadline, with a `progress` message each time;
  the result is `ok`, `timeout`, `cancelled` or `failed`.

  The pruning limits of one channel (`channel.update` with `limits`, a person's command only): the
  gateway reads the channel, compares its limits and revision with what the person saw, changes the
  two numbers in what it has just read, saves it once and reads it again. When the engine kept
  something else than the asked limits and nothing but the limits differs, it puts the old ones back
  once. It never writes over another change, and the definition does not leave the gateway.

- **Queue** (`src/queue.ts`): while the link is down, channel changes wait on disk, coalesced
  to the latest state per channel, and command results are kept until sent. Both are bounded
  (20,000 channel entries, 1,000 results); anything dropped is counted and shown.

## CLI

```
fivo-gateway run                                   start the gateway (the default)
fivo-gateway enroll --url <fivo> [--ca <pem file>]   the one-time code is asked for, hidden
                                                     (a pasted "fivo-gateway enroll <code>" is
                                                     read as its code)
fivo-gateway status [--json]
fivo-gateway diagnose
fivo-gateway rotate-cert
fivo-gateway seal-credentials --engine <engine id>
fivo-gateway support-bundle [--out <file>]
fivo-gateway second-look install <folder> | install --download | status | remove
fivo-gateway goodbye [--state-removed]
fivo-gateway version
```

- `enroll` takes the one-time code from standard input, never from the command line (a
  command line shows in the process list and the shell history). On a console it asks for
  the code with the input hidden; when standard input is piped, as the installers do, it
  reads one line. The code is never echoed, logged or put in an error; an empty or over-long
  input is refused with exit code 2 before anything is sent. The older form
  `enroll <code> --url <fivo>` still works. It makes a P-256 key for the client certificate and an X25519 key for sealed
  credentials, and posts `{token, csr, sealing_public_key}` to `/gateway/enroll`. It stores
  the certificate, the chain, the `gateway_id` and Fivo's command-signing public key. No
  private key is ever sent. `--ca` names the CA of the hub's server certificate when it is
  not a public one; it is kept in the state folder and added to the system roots.
- `status` prints what the running gateway's status page reports.
- `diagnose` checks DNS for the Fivo address, says which proxy the link uses (or that it
  connects directly) and opens a tunnel through it, opens TLS to Fivo with the client
  certificate, shows the
  days left on the certificate, and for each engine checks that it is reachable and that its
  certificate matches the pin. It sends no credentials.
- `rotate-cert` makes a new key, asks for a new certificate over the connection
  authenticated by the current one (`POST /gateway/renew`) and stores both. The service does
  the same by itself at two thirds of the certificate's life.
- When the certificate has already expired (the gateway was off or offline past its end),
  renewal cannot work: the edge refuses an expired certificate. The gateway then recovers by
  itself, at start and before each new connection attempt, and `rotate-cert` does the same:
  it asks Fivo for a one-time nonce (`POST /gateway/recover/challenge`), makes a new key, and
  signs the nonce, its gateway id and the hash of the new certificate request with the old
  key (`POST /gateway/recover`). Both requests go without the client certificate; no private
  key leaves the machine. Fivo recovers only an active gateway whose certificate ended at
  most 90 days ago, and shows "Recovered after expiry" on the Gateways page for 7 days. When
  Fivo refuses, the log has one line, `certificate.recovery_refused`, that says to enroll the
  gateway again; the gateway asks again at most once an hour. Needs gateway 0.1.8 or newer.
- `database-setup-script` prints an optional SQL script: it makes a login for the engine's own
  PostgreSQL database that is limited to the health columns, for a customer who wants that. Fivo
  is set up without it; see "Reading the engine's own database" below.
- `supporting-database-setup-script` is refused: supporting databases are not available yet.
  `supporting-database-remove-script` still prints the script that takes away what an earlier test
  build made; see "Reading a database beside the engine" below.
- `seal-credentials` seals an engine login typed at a prompt, on the gateway host; see
  "Sealing engine credentials" below.
- `goodbye` tells Fivo that this gateway is being uninstalled, so its row shows "Removed from
  host". The uninstallers run it before they stop or delete anything. One try, 10 seconds,
  one line printed, exit code 0 either way. It revokes nothing: revoking stays a person's step.
- `support-bundle` writes one JSON file with the log and the settings. It leaves out keys,
  sealed credentials, channel names and message content; engines appear by id, address and
  certificate fingerprint.

Settings come from environment variables only:

| Variable                   | Meaning                                       | Default               |
| -------------------------- | --------------------------------------------- | --------------------- |
| `FIVO_GATEWAY_STATE`       | State folder                                  | see below             |
| `FIVO_GATEWAY_STATUS_PORT` | Port of the status page                       | 8377                  |
| `FIVO_GATEWAY_STATUS_LAN`  | `1` serves the status page on the LAN as well | off: `127.0.0.1` only |

## Proxy

Some networks reach the internet only through an HTTP proxy. The gateway honours
`HTTPS_PROXY` (or `https_proxy`) for the link to Fivo: the WebSocket, the long-poll
fallback, `enroll` and certificate renewal. It asks the proxy for a `CONNECT` tunnel to the
Fivo address and runs TLS, with its client certificate, inside the tunnel, so the proxy sees
only the host name and port.

- The value is an `http://host:port` address; `http://user:password@host:port` sends Basic
  credentials to the proxy. The credentials are never logged or printed.
- `NO_PROXY` (or `no_proxy`) lists hosts reached directly: `*`, a name, or a suffix such as
  `.example.com`, comma-separated.
- Engines are on the local network and are always reached directly.
- `diagnose` prints the proxy it used as `host:port (from HTTPS_PROXY)`, and the status page
  shows the same under `link.proxy`.
- A proxy that inspects TLS (replaces certificates) will not work: the gateway checks Fivo's
  certificate and Fivo's edge checks the gateway's.

## Sealing engine credentials

Engine logins are sealed to the gateway's X25519 key and Fivo stores only the ciphertext.
The person who holds the engine login seals it on the gateway host, so nobody else ever sees
it (M8, decision 1):

```
fivo-gateway seal-credentials --engine <engine id>
```

- Give each gateway its own Mirth user, named for the gateway (for example
  `fivo-gateway-lab1`), not `admin`. The gateway signs in to Mirth as the account it is
  given, and Mirth writes every call to its event log under that name: the channel list and
  its metadata every five minutes, one "Get channel" per channel on the first pass after a
  start, once a day and whenever a channel is saved, the status poll, and whatever people
  and agents read through Fivo. Under `admin` those rows bury what people did on the engine;
  under a user of its own the engine's audit trail stays readable and the gateway's access
  can be changed or removed without touching anyone else's. A person creates the user in the
  Mirth Administrator (Settings, Users): the gateway cannot create engine users. The same
  applies to the account entered in "Add a Mirth engine" in the web app.
- It asks for the engine user name and then the password at a prompt on the terminal.
  Neither is shown while it is typed. Backspace works; Ctrl-C cancels.
- The login comes from the prompt only. There is no flag, environment variable or file for
  it, so it never lands in shell history, a process listing or a file on the host. Anything
  on the command line other than `--engine <engine id>` is refused.
- The organization id, the gateway id and the sealing key are read from this gateway's own
  state folder (`identity.json`, and the public half of `sealing.key`). The login is bound to
  all three and to the engine id, so the sealed JSON opens only on this gateway, for that
  engine. The engine id is the one the Engines tab shows.
- Standard output is the sealed JSON `{"enc":"...","ct":"..."}` and a line end, nothing
  else: exactly what the Credentials form in the web app accepts (paste it, or save it with
  `> sealed.json` and choose the file). It is ciphertext, so it can be sent by any channel.
  Prompts and messages go to standard error.
- Nothing typed is written to the log, to an error message or to a support bundle.
- If the engine is not in the gateway's stored configuration yet, it says so (check the id
  for a typing mistake) and seals all the same.

| Exit code | Meaning                                                                                                                                              |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0         | Sealed.                                                                                                                                              |
| 2         | Refused: the gateway is not enrolled (or its state folder cannot be read), standard input is not a terminal, an input was empty or cancelled, usage. |
| 1         | The sealing itself failed, or the sealing key is not the one the gateway enrolled with.                                                              |

Where to run it:

- **Container**: `docker exec -it <container> fivo-gateway seal-credentials --engine <engine id>`
  in the running gateway container. `-it` is needed: without a terminal it refuses. (Or
  `docker run --rm -it -v fivo-gateway:/var/lib/fivo-gateway <image> seal-credentials --engine <engine id>`
  with the same state volume.)
- **Windows**: the service runs as SYSTEM and its state folder
  `%ProgramData%\Fivo\Gateway` is readable by SYSTEM and Administrators only. Open an
  elevated prompt (Run as administrator) and run
  `fivo-gateway.exe seal-credentials --engine <engine id>` from the install folder. It reads
  `%ProgramData%\Fivo\Gateway`, the folder the service uses, unless `FIVO_GATEWAY_STATE` is
  set; if the service was installed with another state folder, set `FIVO_GATEWAY_STATE` to
  that same path in the prompt first. From a prompt that is not elevated it answers "not
  enrolled", because it cannot read the folder. The service keeps running meanwhile.

**From slice 8g, sealing on the host is a fallback.** The normal way to add an engine is
"Add Mirth engine" on the Gateways page of the web app: the login is sealed in the browser
to this gateway's key, and the gateway finds the engine's certificate, server id and
version itself (`gateway.discover_engine`). Use `seal-credentials` on the host only for a
gateway older than 8g, or when the login must not be typed into a browser.

**The address lock (M23).** A sealed login can carry the address it was sealed for, and the
certificate. The web form and `fivo-gateway seal-credentials` (for an engine that is in the
gateway's configuration) seal the address in. A lock that is there is always enforced; a
login without one works as before.

- When an engine is added, the gateway compares the sealed address with the address in the
  command before it connects or looks up a name. Another address answers `address_mismatch`.
  A sealed certificate is compared with the one the server shows, before the login is sent;
  another one answers `cert_mismatch`. One attempt, nothing is tried again.
- After that, a stored login is sent only while the engine's address in the signed
  configuration is the address it was sealed for. If the two differ the gateway sends
  nothing to the engine and shows it as not answering with the code
  `credentials_unreadable`; its log has one `engine.login_withheld` line with the engine id
  and the code `address_mismatch`. Seal the login again for the engine to fix it.
- Two addresses are the same when scheme, host (in any case, with or without a closing dot),
  and port are the same; `https://host` is port 443. The sealed certificate is not compared
  after registration: the pin in the configuration rules, and a certificate renewal changes it.

### tools/seal-credentials (for the test engine)

`tools/seal-credentials` seals from a local file with the ids and key given by hand. It is
for Rob's PC and the test engine; a customer uses the command above.

```
pnpm --filter @fivo/gateway seal-credentials --env-file <path to a local file> \
     --sealing-key <the gateway's sealing public key> \
     --org <org id> --gateway <gateway id> --engine <engine id> \
     [--user-var MIRTH_USERNAME] [--password-var MIRTH_PASSWORD]
```

- The file holds `NAME=value` lines; the two variables name the engine's user and password.
  The script reads them and never prints them, not even in an error.
- The sealing public key is `gateways.sealing_public_key` (set at enrollment); the ids are
  the rows' ids. The login is bound to all three, so the sealed blob opens only on that
  gateway for that engine.
- Standard output is the sealed JSON `{"enc":"...","ct":"..."}` and nothing else. Its UTF-8
  bytes are what `engine_credentials.ciphertext` holds; the hub sends it to the gateway in
  the signed config.

## Status page

Read-only, no sign-in, no secrets: `GET /` (HTML), `GET /status.json`, `GET /healthz`. It
shows the link state and transport, the last heartbeat, the certificate expiry, which engines
answer (by engine id, with a fixed code such as `pin_mismatch` or `login_refused`), the
number of queued messages and the version.

## Keystore scan

With the certificate pass (at most every six hours per engine) the gateway reads two files
on the engine's host, when it runs there: the engine keystore named in
`conf/mirth.properties` (`keystore.path`, `keystore.type`, default JCEKS; JKS, JCEKS and
PKCS12 are read) and the trust store of the engine's JRE (`jre/lib/security/cacerts` in the
engine's folder, else `JAVA_HOME`). Only certificate metadata is sent: fingerprint, names,
dates, key size. Private-key entries are counted and never opened. `keystore.storepass` is
used in memory for the store's integrity check during one scan; it is never logged, stored
or sent, and `keystore.keypass` is never read.

The engine's folder is looked for, on Windows, in `Mirth Connect` under `%ProgramFiles%`,
`%ProgramW6432%`, `%ProgramFiles(x86)%` and the root of the system drive, then in every
folder beside those whose name starts with `Mirth Connect` (for example
`Mirth Connect 4.5.2`); on Linux in `/opt/mirthconnect`, `/usr/local/mirthconnect` and
`/opt/connect`. These folders are tried only for an engine whose address is this machine:
`localhost`, a loopback address, this machine's name or one of its addresses, or a name
that resolves to those here (its full name, an alias, a hosts-file entry). Of these folders
the one is taken whose `conf/mirth.properties` has the port of the engine's address as its
`https.port` (8443 when the file names none), and none when no port matches: a host can
hold two engines, and one engine must not get the other's keystore.
Another folder, or the switch, goes in the optional
`settings.json` in the state folder (read at every scan, never sent to Fivo):

```json
{
  "keystoreScan": true,
  "engines": { "<engine id>": { "mirthHome": "D:\\Mirth Connect" } }
}
```

`"keystoreScan": false` or `FIVO_GATEWAY_KEYSTORE_SCAN=0` turns the scan off (both stores
then report `off`). A `settings.json` that is not valid turns it off too, with the log code
`settings.invalid`.

Where no home is the engine's, both stores report `unavailable` with one of three codes:

| Code                        | When                                                                                                                                                                     |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `engine_on_another_machine` | No `mirthHome` is set and the engine's address is known to be another machine: a foreign IP address, or a name that resolved to one. By design: files are read only here |
| `properties_unreadable`     | The look for `conf/mirth.properties` was refused (file rights) in a folder tried, and no other folder was taken as the engine's                                          |
| `no_properties`             | Anything else: no such file, none on the engine's port, or an address that did not resolve and so is not known to be elsewhere                                           |

A container is a machine of its own here. For `properties_unreadable`, give the gateway's user
read access to the file and to the keystore it names; the settings file holds the keystore
password, which that user can then read. Fivo never reads these files over the network.

The gateway's own log gets one line, `certificates.no_properties`, with the reason
(`engine_not_on_this_host`, `engine_address_not_resolved`, `properties_not_readable`,
`no_default_home_has_properties`, `no_home_on_the_engine_port`,
`home_setting_has_no_properties`, `engine_unknown`) and the folders tried. Where the engine
does run on this machine, the fix is the `mirthHome` setting above, with the folder that
holds `conf\mirth.properties`.

A Fivo of before these codes refuses a whole pass that has one (`certificates_rejected`). The
gateway then sends that pass once more at once, with `no_properties` in their place (log code
`certificates.older_words`), and keeps to that word until the next link.

### TLS handshake probe (M13 CC2)Once a day per engine, and for a channel when its revision changes, the gateway opens one TLShandshake to each of the engine's own listeners (HTTP, TCP/MLLP and Web Service listeners) andto the engine's admin server, and closes it right after the handshake. It never writes anapplication byte, so it creates no message anywhere. It records the protocol version, thecipher, the leaf certificate's fingerprint and dates, whether the chain validates and whetherthe name matches, or a fixed word (`no_tls`, `refused`, `timeout`, `dns`). The endpoints ofoutbound senders are probed only while the organization has turned partner probing on inFivo (off by default). Database, file, SFTP/FTP, JavaScript and channel connectors are neverprobed. At most 4 handshakes at once and 200 per pass, 5 seconds each.`"tlsProbe": false` in `settings.json` or `FIVO_GATEWAY_TLS_PROBE=0` turns the probe off.

### Engine access pass (M13 CC4)

Every five minutes per engine the gateway reads the engine's users, its new events and, once
an hour, four settings of the data pruner. All three are read-only calls on the allow-list.
Of a user it keeps the engine's id, the user name, first and last name, the role text and the
last login; the e-mail address, phone number and password data are dropped on the gateway.
Of an event it keeps the id, time, level, a fixed action code, the outcome, the user id, the
IP address and the channel id; the event's attributes and its name never leave the gateway.
The events of the gateway's own engine account are counted per day and action instead of
being sent one by one. The event cursor per engine is kept in `access.json` in the state
folder (ids only) and moves once Fivo took the pass.

## State folder and keys

Linux and the container: `/var/lib/fivo-gateway`. Windows: `%ProgramData%\Fivo\Gateway`.

| File                                 | What                                                      | Mode |
| ------------------------------------ | --------------------------------------------------------- | ---- |
| `tls.key`                            | P-256 private key of the client certificate               | 0600 |
| `sealing.key`                        | X25519 private key that engine credentials are sealed to  | 0600 |
| `tls.crt`, `chain.pem`, `hub-ca.pem` | Certificate, its chain, the optional hub CA               | 0644 |
| `identity.json`                      | `gateway_id`, `org_id`, Fivo address, pinned command key  | 0644 |
| `config.json`                        | The signed config as it arrived (credentials stay sealed) | 0600 |
| `queue.json`, `seen-commands.json`   | The queue; command ids seen, to their deadline            | 0600 |
| `deployments.json`                   | Only with `deployment_facts`: proved revisions, the queue | 0600 |
| `gateway.log`                        | JSON lines, rotated at 5 MB                               | 0600 |
| `settings.json`                      | Optional local settings: the keystore scan (see above)    | 0644 |

On the link (the WebSocket, the long-poll fallback and renewal) the gateway presents
`tls.crt` followed by the intermediate from `chain.pem`, never the root, so an edge that
trusts only the root accepts it. The leaf stays first, so the fingerprint Fivo checks is the
leaf's. On an older install without `chain.pem` the leaf goes alone and the log gets the
warning code `link.chain_missing` once per start; the next certificate renewal stores the
chain again.

Private keys are made on this machine and never leave it. Engine credentials exist in the
clear only in memory, while a login is sent: the config holds them sealed (HPKE) to
`sealing.key`, bound to the organization, gateway and engine ids. On Windows there are no
file modes: `enroll` and `windows/install.ps1` restrict the folder to SYSTEM (the service
account) and Administrators. Logs carry engine ids, command ids and channel ids only, never
channel names, engine answers or message content.

## Install

A site installs a release with one copy-ready line from the Gateways screen of Fivo (amended
9 Dec 2026). The line starts with the one-time code and carries the release tag and the
SHA-256 of that release's installer: it downloads the installer, compares the hash, and runs
it only if they match, with the code piped to it on standard input (never an argument). The
installer then compares every file it downloads with the hashes that the release workflow
wrote into it. The shape of the lines is in `public/README.md`, which is the README of the
public repository; the web app builds them (`apps/web/src/gateways.ts`) from the api's
`GATEWAY_RELEASE_VERSION`, `GATEWAY_INSTALL_SH_SHA256` and `GATEWAY_INSTALL_PS1_SHA256`.

Minimum system: 64-bit Windows 10 version 1607 or Windows Server 2016 or newer with Windows
PowerShell 5.1 (the gateway is built on Node 26), or Linux with Docker, or with systemd and
Node 26. The gateway does not have to run on the engine's host: any supported machine that
reaches the engine works. `install.ps1` stops first, with a plain message, on a Windows
older than 10.0.14393.

`enroll` reads one line and takes the code out of it: the line is trimmed, and a pasted
`fivo-gateway enroll <code>` (the form the Gateways screen showed before 9 Dec 2026; any
case) is read as `<code>`. What is left must still be at most 512 printable characters with
no space in it, or nothing is sent.

- **Windows** (`windows/install.ps1`, elevated PowerShell on 64-bit Windows):
  `install.ps1 -Version gateway-vX.Y.Z [-Url https://gw.fivo.io] [-Proxy http://host:port] [-InstallDir <folder>] [-From <folder>]`.
  It downloads `fivo-gateway-windows-x64.exe`, `fivo-gateway-service.exe` (WinSW) and
  `fivo-gateway-service.xml` from the release into a new temporary folder and stops on any
  SHA-256 mismatch, before anything is copied. It copies them to the install folder, limits
  `%ProgramData%\Fivo\Gateway` to SYSTEM and Administrators, asks for the one-time code with
  `Read-Host -AsSecureString` and hands it to `fivo-gateway enroll --url <Url>` on standard
  input, installs and starts the service, and prints `fivo-gateway diagnose`. There is no
  `-Token` parameter any more. Run again with a newer `-Version` (and that release's script)
  to upgrade in place: the service is stopped, the files are swapped, the service is
  started; the state folder is kept. `-Proxy` is used for the download and is written to
  the installed WinSW file as `HTTPS_PROXY`; an upgrade without `-Proxy` keeps it.
- **Windows, removal** (`windows/uninstall.ps1`): runs `fivo-gateway goodbye` first, then
  stops and removes the service and the program folder. `-RemoveState` also deletes the state folder. Rob must also revoke the
  gateway in the Gateways tab; the script says so.
- **Linux** (`linux/install.sh`, POSIX sh, as root):
  `install.sh --version gateway-vX.Y.Z [--url ...] [--proxy ...] [--from <dir>]`, and
  `--uninstall [--remove-state]`. With Docker it pulls `ghcr.io/robleo50/fivo-gateway` by
  the digest written into the script, keeps state in the named volume `fivo-gateway`, reads
  the code hidden, enrolls once in a throwaway container with the code on standard input,
  and runs the container `fivo-gateway` with `--restart unless-stopped` (and `HTTPS_PROXY`
  if given). Without Docker, or with `--from`, it checks `fivo-gateway-linux-x64.cjs`
  against its hash and installs a systemd unit that runs it as the system user
  `fivo-gateway` with a `0700` state folder. That path needs Node 26 on the `PATH` and
  stops with a clear message if it is missing; it never installs Node. Both paths end with
  `diagnose`.
- **Source files refuse to run.** In this tree the hash tables hold placeholders. The
  release workflow fills them (`release/pin-installers.mjs`). A script with unfilled
  placeholders stops, unless `-From` and `-AllowUnpinned` (`--from` and `--allow-unpinned`)
  are both given: that is for tests only and prints a loud warning. A filled script installs
  its own version only.
- **Signing.** The Windows executable is not signed yet. `install.ps1` carries the check
  (Authenticode status `Valid`, signer subject containing "Linkworks Inc") behind a switch
  that the release workflow turns on (`pin-installers.mjs --require-signature`); it is off.

## Remote update

From gateway-v0.1.2 an admin in Fivo can ask a gateway to update itself to the release Fivo is
set to (`gateway.update`, a signed command addressed to the gateway, not to an engine). The
gateway never runs an installer itself and never takes a download address from the command.

What the gateway checks, in this order, after the signature, addressee, deadline and replay
checks of every command:

1. `update_disabled`: the local switch is off (below).
2. `not_newer`: the version asked for is not strictly newer than the running one.
3. `update_unsupported`: the install kind has no updater (`docker`, `manual`, or unknown).
4. `bad_args`: the installer named is not the one of this platform.

Then it downloads `install.sh` or `install.ps1` of that release from
`https://github.com/robleo50/fivo-gateway/releases/download/<version>/` (https only, redirects
only to `github.com`, `objects.githubusercontent.com` and
`release-assets.githubusercontent.com`, at most 1 MB, through the proxy settings of the link),
compares its SHA-256 with the one in the signed command (`hash_mismatch` removes the file),
stages it in `<state>/update/` and writes `<state>/update/request.json`. It answers
`{staged_version}`; Fivo shows "restarting" until the gateway links again with the new version.

On Linux the gateway runs unprivileged and the updater runs as root, so **root trusts nothing
the gateway's user can write**. The request is only a wish, "update to version X". The root
runner never reads the staged file: it downloads that release's `install.sh` and `SHA256SUMS`
itself (https only, into a folder only root can reach), requires the installer's SHA-256 to
equal the `install.sh` line of `SHA256SUMS` and the hash in the request, requires the version
to be strictly newer than the installed one, and reads the switch, the proxy and the installed
version only from root-owned files. The gateway's own download and check make its answer to
Fivo informative; nothing of it is run by root.

### The local switch

`off` refuses every remote update on this host, whatever Fivo is set to. Set it with the
installer (`--remote-update off` on Linux, `-RemoteUpdate Off` on Windows; `on`/`On` turns it
back). The gateway reports the switch in its host facts.

| Install         | Where the switch is                                                                                                                                                                                  |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux service   | `/etc/fivo-gateway/remote_update`: `allowed` or `off`, root-owned, readable by the gateway. The root runner takes only this file as "allowed"; missing means off. `off` also disables the path unit. |
| Windows service | `<state>\remote_update` holding `off`; missing means allowed.                                                                                                                                        |
| Docker          | `remote_update` in the state volume (a container refuses a remote update either way).                                                                                                                |

On Linux a file `<state>/remote_update` holding `off` (where the switch was before) still
counts as off, for the gateway and for the runner. It can never turn the switch on: either
place says off, it is off.

### Updater files

| File                               | Where                        | What it does                                                                                                                                                                                                                                                                                                                              |
| ---------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `update-runner.sh`                 | `/opt/fivo-gateway`          | Root. Takes the version from the request, downloads `install.sh` and `SHA256SUMS` of that release itself and checks them, keeps the old program in `/opt/fivo-gateway.prev`, runs the installer, waits for the link, rolls back if it does not come.                                                                                      |
| `fivo-gateway-update.path`         | `/etc/systemd/system`        | Watches `<state>/update/request.json`.                                                                                                                                                                                                                                                                                                    |
| `fivo-gateway-update.service`      | `/etc/systemd/system`        | One-shot, root: runs `update-runner.sh`.                                                                                                                                                                                                                                                                                                  |
| `/etc/fivo-gateway/remote_update`  | root-owned, 0644             | The switch: `allowed` or `off`.                                                                                                                                                                                                                                                                                                           |
| `/etc/fivo-gateway/proxy`          | root-owned, 0600             | The proxy the runner downloads through (only when the gateway was installed with `--proxy`).                                                                                                                                                                                                                                              |
| `/opt/fivo-gateway/VERSION`        | root-owned                   | The installed release, for "strictly newer".                                                                                                                                                                                                                                                                                              |
| `/var/log/fivo-gateway-update.log` | root-owned                   | The installer's output of the last update.                                                                                                                                                                                                                                                                                                |
| `update-runner.ps1`                | the install folder (Windows) | As SYSTEM, started by the one-time scheduled task "Fivo Gateway Update", which it removes: checks the staged installer's hash, requires a version strictly newer than the file `VERSION` in the install folder, keeps the old folder, installs, waits, rolls back. The service is LocalSystem already, so there is no boundary to defend. |

Both runners write `<state>/update/outcome.json` (`succeeded`, `rolled_back` or `failed`); the
gateway reports it as `last_update`. `install_kind` in the state folder (`systemd`,
`windows-service`, `docker`, `manual`) is written by the installer. A gateway in Docker is
updated on its host with the new install line. Both runners are release assets and are pinned
by hash in the installers, like the executables.

A gateway installed before gateway-v0.1.2 has no updater: run the new install line on its host
once.

## Packaging and release

- **Container**: `apps/gateway/Dockerfile` (Node 26 Alpine, user `node`, one volume at
  `/var/lib/fivo-gateway`, health check on `127.0.0.1:8377/healthz`) is the image this
  repository's CI builds. The released image is built from `public/Dockerfile`, which only
  copies the released bundle in.
- **Windows**: `pnpm --filter @fivo/gateway build:sea` builds `dist/fivo-gateway.exe`, a Node
  single executable application (no Node install at the site). CI builds it on a Windows
  runner when files under `apps/gateway`, `packages/protocol` or `packages/engine-connector`
  change, and runs `windows/test/install-test.ps1` there.
- **Public repository**: `robleo50/fivo-gateway` is a one-way mirror of `apps/gateway`,
  `packages/protocol` and `packages/engine-connector`, with the files of `public/` at its
  root (licence, README, workspace files, its own lockfile, `release.yml`). The CI job
  `gateway-mirror` builds that tree on every run (`tools/gateway-mirror/build-tree.sh`) and
  fails if a path is off the allow-list, a secret-looking file is present, gitleaks finds
  anything, or the tree does not install and build by itself
  (`tools/gateway-mirror/check-tree.sh`). Publishing the tree is not built yet.
  `public/pnpm-lock.yaml` is the lockfile of that smaller workspace: when a dependency of
  the three folders changes, build the tree, copy the root `pnpm-lock.yaml` into it, run
  `pnpm install --lockfile-only` there and copy the result back; the CI job fails until
  that is done.
- **Release**: a tag `gateway-vX.Y.Z` pushed in the public repository runs
  `public/.github/workflows/release.yml` there. It builds the Windows executable, fetches
  WinSW (one pinned v2 release, checked against its upstream SHA-256 before it is renamed),
  builds the Linux bundle, builds and pushes the image and records its digest, writes the
  hashes and the digest into `install.ps1` and `install.sh`, writes `SHA256SUMS` over every
  asset, adds build provenance attestations, and creates the GitHub Release. It uses no
  secret other than `GITHUB_TOKEN`. Nothing in this repository cuts a release.
- **Check scripts** (M12 B): `windows/fivo-gateway-check.ps1` and
  `linux/fivo-gateway-check.sh` are release assets too, listed in `SHA256SUMS`. Read-only, no
  network, exit 0: each prints which gateway (id and Fivo address from `identity.json`, and
  nothing else from the state folder) is on the machine, or that there is none. The Gateways
  page offers a hash-pinned line for each ("Check a machine"). Tests:
  `windows/test/check-test.ps1`, `linux/test/check-test.sh` (made-up machines) and
  `linux/test/check-docker-test.sh` (a real Docker, the container running and stopped).

## Tests

`pnpm exec vitest run apps/gateway` runs everything against the fake hub and the fake Mirth
on local ports, with a throwaway CA, certificates and signing key made in the test. Nothing
in the tests connects anywhere else.

The installers have their own tests, which install nothing: `linux/test/install-test.sh`
(stand-ins on the `PATH`) and `windows/test/install-test.ps1` (a stand-in executable built
in the test). Each proves that a wrong hash is refused before anything is installed, with
the same run and the right hash as the positive control.

## Reading the engine's own database

The gateway can read health facts from the engine's own PostgreSQL database: storage per
channel, the oldest message, queue age, blocked sessions, long queries and connections in
use. The login may read the whole database, message content included. The gateway does not: it
sends only the fixed queries of one list (`ENGINE_SQL` in `src/engine-database.ts`), and a test
refuses a text on that list that names a content table or any column not allowed by name.

1. The database administrator makes a login on the engine's PostgreSQL server, 14 or newer:

   ```sql
   CREATE ROLE fivo_reader LOGIN PASSWORD '<choose-a-password>';
   GRANT pg_read_all_data, pg_monitor TO fivo_reader;
   ```

   PostgreSQL 13 and older has no `pg_read_all_data`; the engine's page says what to grant instead.

2. An admin enters the user name and the password on the engine's page, Database. The browser
   seals them for this gateway. The gateway reads within seconds and the page shows the answer.

This needs a gateway with the feature `engine_database_read_all`. **An older gateway refuses such a
login** (`login_too_wide`) and reads nothing: update the gateway first, then give the login more
rights.

On every new connection the gateway first tests the login. It is refused whole, the connection is
closed and no query runs, when the login can do more than read: a superuser, one that may create
databases or roles, replicate or bypass row security; one that owns anything, may create in a schema
or the database, or may write to any table, view, column or sequence; a member of a role other than
`pg_read_all_data`, `pg_monitor` and the three roles inside `pg_monitor`; one that may give such a
role to others; or one that may call a function that runs with its owner's rights. Creating through
`PUBLIC` is reported as a fact and not held against the login. Fivo never asks you to change the
rights of `PUBLIC` or of the engine's own role.

When the login holds the two roles and they have no effect (`NOINHERIT`, as the limited login has),
the gateway reads what it can and the engine's page gives the statement that mends it.

A login limited to the health columns, made by `fivo-gateway database-setup-script`, keeps working.
A new channel's tables are answered as "not granted" for it until the script runs again.

Once an hour the gateway also reads how full the drives are that hold the database, when the
database runs on the gateway's own machine: it first checks that the connection ends here and that
the server's data folder is here. It needs `pg_monitor` in effect. A database on another machine,
in a container or behind a forwarded port is answered as "not on this machine". On Linux the
gateway's account often may not look into the write-ahead log's folder; the answer then says that a
drive is missing. A path never leaves the gateway.

When a person lowers a channel's pruning limit, the page can ask once how many messages are older than
the asked days (`older_than`): the same fixed count, with the number of days as a bound value, stopped
at 50,000. Only the numbers leave the gateway.

Derby, MySQL, Oracle and SQL Server are not supported yet.

The connection is read-only, one at a time, with TLS and the server certificate checked or
pinned (clear text only to the same machine), and with time limits. Every query is fixed text
in the gateway; none comes from Fivo, an agent or a person. Only numbers, times, fixed codes,
channel ids and connector numbers leave the gateway; a database error leaves as a fixed code
and PostgreSQL's five-character SQLSTATE, never its message.

## The second look

**Not available yet.** It belongs to supporting databases, which are switched off in this release:
`second-look install` is refused, and nothing starts a second look. `status` and `remove` work. What
follows describes the build for the day it is released.

Optional (M30 L6). When Fivo screens a supporting database, rules decide which columns hold only
codes. The second look reads the words of those columns with a small AI model on this machine and
blocks a column whose words look like names, addresses, numbers of a person or clinics. It can
block and never clear. Without it a screen still works and says that the second look did not
happen. No word leaves the machine for it.

### What is installed, and from where

| File                | Size   | What                                        |
| ------------------- | ------ | ------------------------------------------- |
| `model_quint8.onnx` | 197 MB | the model, in 8-bit numbers for a processor |
| `tokenizer.json`    | 9 MB   | its vocabulary                              |

Both are from the model `knowledgator/gliner-pii-base-v1.0` by Knowledgator, licence Apache 2.0,
at one fixed commit of <https://huggingface.co/knowledgator/gliner-pii-base-v1.0>. They are in no
release file, image or executable of the gateway. Their SHA-256 values are fixed in
`src/second-look/files.ts`; a file is checked while it is installed and again each time it is
loaded, and a file that differs is not used. The program that runs the model, the WebAssembly
build of ONNX Runtime 1.31.1 (MIT), is part of the gateway.

```
fivo-gateway second-look install --download   205 MB from huggingface.co
fivo-gateway second-look install <folder>     from files brought to this machine
fivo-gateway second-look status               ok, missing or differs, per file
fivo-gateway second-look remove
```

- `--download` asks only the pinned address, over https, and follows its redirects (the site keeps
  large files on other hosts of its own, so a firewall has to allow those too). It uses
  `HTTPS_PROXY` when it is set and sends nothing about the gateway.
- **Without internet**: on another computer, open the "Files and versions" page of the model at
  commit `5401231a6168725c3e8c7255a8992d6160db4f3d`, download `onnx/model_quint8.onnx` and
  `tokenizer.json`, bring both to the machine in one folder and give that folder to `install`.
- **Container**: `docker cp <folder> <container>:/tmp/second-look`, then
  `docker exec <container> fivo-gateway second-look install /tmp/second-look`.
- **Windows**: from an elevated prompt in the install folder, as for `seal-credentials`.
- `install` ends with one look at made-up words and says whether it runs on this machine.

It needs about 1.1 GB of memory while it runs and 205 MB of disk. It uses two processor cores, at
a lower priority than everything else (on Linux it is also the first to be ended when memory runs
out), takes one to two seconds to start and then about 0.04 s a
word on a current PC.

A screen has 25 seconds in all, and the look gets what the database part leaves of them. A machine
that is too slow for that answers that the second look failed; it is never shown as done.

### How it is kept apart

The gateway starts itself a second time for one look and that process ends after its answer
(`src/second-look/second-look.ts`). It gets the words on standard input and the folder of the
model, and no login, address or config; its environment is empty but for Node's options and, on
Windows, `SystemRoot`. Limits: 200 lists, 30 words a list, 24 characters a word, 5 minutes, one
look at a time, 1.5 GiB for the model and 512 MB for the rest. Over a limit, a crash, a slow run
and an answer that does not fit the lists are all `failed`. No word is logged or put in an error.

What stops it from using the network: Node's permission model, on Linux and Windows alike. The
process is started without the right to open or accept a connection, look up a name, start a
program, write a file, or read one outside the program and the model's folder; its threads have
the same limits. It checks this itself and reads no word when it is not so. What does not stop it:
the operating system. There is no firewall rule and no separate account or network for this
process, so a fault inside Node itself could get past this. The model is data with a pinned
digest and runs inside WebAssembly, which has no network of its own.

### How good it is

A check, not a guarantee: it misses some lists and blocks many harmless ones, short codes above
all. The numbers and the made-up lists are in `tools/second-look-trial` of the main repository
and in the design of the change `m30-supporting-databases`.

## Reading a database beside the engine

**Not available yet.** Supporting databases are switched off in this release, for every gateway and
by the code: the setup script is refused, a config never holds such a database, and the gateway
connects to none. Only `supporting-database-remove-script` works. What follows describes the build
and changes with `openspec/changes/supporting-databases-redesign`; do not set one up from it.

Channels often route or hold results by rows in a PostgreSQL database of their own. The gateway
can say whether such a database is reachable, whether a table is there, and how many rows wait
by a code column and for how long. It reads no row out of it. It asks only when someone asks:
nothing runs on a timer. No released gateway has this (the feature
`supporting_databases`).

1. A database administrator runs the first script on that database, as a superuser:
   `fivo-gateway supporting-database-setup-script > fivo-first.sql`, then `psql -d <database> -f
fivo-first.sql`. Two settings stand at its top: the login's name (`fivo_reader_ext`) and the
   schemas whose tables may be screened (`["public"]`). The script holds no password; set one
   with `\password fivo_reader_ext` and give it to Fivo's connection form.
2. An admin screens the tables in Fivo and confirms the cleared columns once.
3. The administrator runs the second script, which Fivo makes from the confirmed columns. It
   grants `SELECT` on exactly the columns the counts use.
4. After new tables are made, or after the first script ran again, run the second one again too:
   the first takes back every table right of the login.

What the first script makes:

| Name              | What it is                                                                                                                                                                  |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fivo_reader_ext` | The login. It holds no right on any table until the second script, and then only on the listed columns.                                                                     |
| `fivo_screener`   | A role that cannot sign in and is no superuser. It owns the two functions and may read the tables of the named schemas.                                                     |
| `column_facts`    | Numbers about at most 5,000 rows of one column: how many values, how many different, how many look like a name, a date, a phone number and so on. Never a value.            |
| `column_words`    | The short code words of a column that passes every rule, each on at least 10 rows or listed by the database's own rule. Nothing for any other column, whoever asks and how. |

A column is blocked unless it is cleared: a list of words the database itself enforces, a shape
that only a code has (at least 200 values, at most 30 different ones, each on at least 10 rows, at
most 24 characters, nothing that looks personal), a yes/no column, or a time the database sets
itself. A listed word in its name or comment (`patient`, `zip`, `clinic` and the like) or a key to
a column that is blocked, or keys to more columns than Fivo follows, block it whatever it holds. So does being computed from other columns.

Split tables are left out of this version: a table that is divided into parts, a part of one, and a
table that shares its rows with others through inheritance. No column of such a table is cleared or
counted, and no column with a key to one (`split_table`, `key_link`). No script and no index changes
that.

Before every question the gateway proves the login: one that can read or write anything beyond the
list, also through a right of `PUBLIC` or an extension's view, is refused whole (`login_too_wide`).
Before a screen it compares both functions with the script: body, settings, owner and rights. A
count that could be too low gives a code and no number: `split_table` (the table was split after its
screen), `row_security`, `foreign_part`,
`needs_index` (a table above 100 MB without an index that starts with the code column),
`table_missing`, `column_missing`, `label_suspended` (the column's type changed, the labels of its
enumeration did, or it takes different words as equal now), `not_granted` (the second script is due),
`count_refused` (PostgreSQL refuses the count itself with every right of the script there, for example
for a time zone it does not know), `lock_timeout`, `busy` or a time limit. A test of the connection has
PostgreSQL plan the same statements a count runs, reads no row, and says the same codes.
The answer of the test for all counts is `ready` or the code of what would stop one of them.

`fivo-gateway supporting-database-remove-script` prints the script that takes away the functions,
the schema and both roles. No table is touched.
