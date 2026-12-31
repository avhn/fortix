# Security

fortix is an early-development local VPN manager, not a sandbox or a managed
multi-user isolation service. Review its source and test it in an isolated
system before trusting it with production access.

## Privilege boundary

```mermaid
flowchart LR
    User[Desktop CLI, app, or tray] --> Socket[Authenticated local socket]
    Socket --> Helper[Root helper]
    Helper --> Native[In-process native TLS and PPP]
    Helper --> External[Optional trusted openfortivpn and pppd]
    Helper --> Network[Owned links, routes, and DNS]
```

The CLI, macOS app, and Linux tray run as the desktop user. The helper runs as
root, executes native TLS/PPP or the optional openfortivpn process, manages
owned network resources, and records recovery state. Native parser and packet
handling code is therefore privileged and part of the trusted computing base.
Openfortivpn and pppd are also privileged when selected; native uses neither.
The helper never loads desktop UI code or reads the user's keychain.

The control socket is `root:fortix 0660`:

- macOS: `/var/run/fortix/fortix.sock`
- Linux: `/run/fortix/fortix.sock`

Each connection is checked using kernel peer credentials. Root and members
of the `fortix` group are authorized; others are refused. Membership grants
machine-wide management of every profile and tunnel. It is not restricted to
profiles created by that user. Authorized members can change a profile's
username, gateway, routing, and DNS domains, and confirm helper-captured
certificate pins for their own attempts. Membership is a trusted role: it permits
changing system routing and split DNS for the whole machine, affecting every user.
Grant it only to users trusted to manage machine-wide network access.

## What the helper accepts

The local newline-delimited JSON protocol uses bounded 64 KiB records and
correlated results. Typed operations cover version negotiation, subscription,
profile list/get/put/delete, connect/disconnect/status, credential answer/cancel,
certificate trust, and bounded redacted logs. Profile mutation is refused
while active. The helper independently performs strict schema validation;
client validation is not an authorization boundary.

Profiles cannot express raw openfortivpn flags, arbitrary configuration paths,
executables, PPP plugins, shell commands, passwords, or MFA seeds. Unknown
fields, duplicate keys, null values, malformed hostnames/domains/CIDRs, and
unsafe profile IDs fail validation. Stored profiles are `root:fortix 0640` in a `root:fortix 0750` directory, not
readable by non-members. Files are accessed
through trusted directories with symlink, ownership, mode, and file-type checks.

Backend selection is limited to `native` or `openfortivpn`; it cannot select an
arbitrary executable. Native supports password and standard FortiToken push/code
continuations without silent backend fallback. Its HTTP headers/bodies, XML, TLS
frames, and PPP negotiation are bounded; redirects and server error bodies are
not replayed or exposed as diagnostics. Every nonempty `Content-Encoding`
token in a bounded HTTP response must be `identity`, matched case-insensitively
after trimming HTTP whitespace. Responses with `Transfer-Encoding` are rejected
unless it is a single `chunked` value and `Content-Length` is absent. Identical
repeated `Content-Length` fields count as one. Conflicting lengths reject the
response; any cookie recovered from the login headers is for logout only.
Login success requires HTTP 200 and exactly one usable `SVPNCOOKIE` in the
headers, with no duplicates or `SVPNCOOKIE` trailers. A nonempty cookie is expired
if `Max-Age` is nonpositive or `Expires` is at or before the gateway's valid
`Date`. A valid `Date` is exactly one field containing one strict HTTP-date.
Without it, `Expires` is checked only for syntax; the client clock is not used
for cookie expiry. Cookies classified as expired, malformed, or out of scope
are never sent back, even for logout. An empty value, quoted or unquoted, is a
clearing directive regardless of expiry or scope and does not block an otherwise
valid challenge. Malformed, duplicate, or contradictory expiry attributes still
reject the reply. For nonempty cookies, `Domain` must match the configured
gateway host and `Path` must cover `/remote/` when present.
Only SP and HTAB are trimmed around cookie and attribute names and values. A
usable cookie preserves its quoted or unquoted representation.
For cookie-bearing replies, Native scans the whole bounded body at commas,
ampersands, CR, and LF, trimming ASCII whitespace and any leading UTF-8 BOMs
from each segment. Auth keys are matched case-insensitively after trimming ASCII
whitespace around the key. Auth fields and a bare `challenge` segment reject
the reply, except that one `ret` with value exactly `1` after segment trimming
is allowed. Other segments are inert. Rejection never allocates a tunnel.
Among parsed headers and trailers, a single distinct usable cookie is retained
only for one best-effort `GET /remote/logout`, and no cookie is sent back if the
usable values disagree.
The native protocol is described in [protocol](protocol.md).

For the optional backend, the helper constructs the openfortivpn argument list itself and executes it
without a shell. Username and realm are supplied through an inherited anonymous
pipe (`-c /dev/fd/3`), never argv or a disk configuration. It uses
a fixed working directory and environment, disabled openfortivpn/PPP DNS
writers, and its own trusted pinentry executable. Password and OTP command-line
flags and code-loading PPP options are never supplied by clients.

Before spawning, the helper checks executable files and their parent
directories for root ownership and unsafe write permissions. On macOS it also
checks loaded dylibs and rejects unsafe library paths. A normal Homebrew tree
is user-writable and must not be executed directly by a root helper. Explicit
installation copies openfortivpn and non-system libraries to a root-owned
location, rewrites Mach-O load paths, and re-signs the copies ad hoc. This does
not prove the original downloaded/build input is trustworthy: administrators
remain responsible for its provenance and checksum verification. Ad hoc signing
checks bundle integrity, not publisher identity; release checksums from the same
download source do not defend against compromise of that source.

The macOS app copies helper inputs from `Contents/Resources/libexec` after one
explicit administrator prompt with a selected desktop `--user`. The runtime
service executes root-owned copies, never a helper left inside a writable app
bundle. The installation step itself trusts the bundle it runs from: the
administrator prompt executes the bundled helper as root, so anything able to
modify `Fortix.app` before that prompt (for example malware running as the same
user) can also replace what gets installed. Source files are opened without
following symlinks and copied from the verified open descriptor, which closes
swap races during the copy but cannot establish publisher identity. Only a
Developer ID signature with a pinned team requirement would; until then, install
from a DMG whose checksum you verified and copy it straight to `/Applications`.
No openfortivpn is bundled. Adding the optional backend is a separate
privileged action, not an implicit fallback. The app is not Developer ID signed
or notarized; use Gatekeeper's per-app **Open Anyway** only after verifying
provenance, never a global disablement.

## Secrets and certificate flow

```mermaid
sequenceDiagram
    participant Client as Desktop client
    participant Helper as Root helper
    participant Backend as Selected backend
    participant Gateway as Gateway
    Client->>Helper: up for stored profile
    Helper->>Client: Attempt-bound password challenge
    Client->>Helper: Keyring or hidden input answer
    Helper->>Backend: Credential for this attempt
    Backend->>Gateway: Verify TLS, then authenticate
    Backend->>Helper: Connected or fixed failure
```

1. A user requests `up` for a stored profile.
2. The helper records the initiating kernel peer UID, retained across automatic
   retries. The optional openfortivpn backend also starts an attempt with a random
   token and trusted pinentry responder; its private relay directory is `0700`.
   Native uses the same challenge broker directly, without a pinentry child.
3. A password/code request is bound to that attempt and routed to the initiating
   client if it is still present, otherwise only to subscribers with the same UID
   or root. Certificate events follow the same rule. Only that UID or root may
   answer, cancel, or trust. Trays ignore prompts for attempts they did not start.
   The first accepted answer wins and expired/obsolete answers are refused.
4. The client reads the OS keyring for passwords, otherwise asks for hidden
   input. Codes use hidden input and are not saved.
5. The secret crosses the local control socket. Native receives it in memory and
   sends it only over verified TLS. Owned request buffers are cleared after the
   write, but Go, TLS, and IPC may retain copies. Openfortivpn receives secrets
   through the attempt-bound relay and Assuan pinentry exchange. A password
   prompt may occur before gateway verification; this does not mean credentials
   have been sent.
6. A native push requires the helper's one-use permit for that explicit attempt.
   Push attempts never auto-reconnect; the user must explicitly connect again.

Secrets are not placed in files, argv, child environment variables, or log
messages. The keyring service is `fortix`; accounts bind the profile ID to a SHA-256 hash
of the gateway host, port, and username. Legacy ID-only entries are not read:
users re-enter and save the password after upgrading. A changed endpoint or
username cannot reuse a previous saved password.
Unavailable or locked keyrings cause a prompt, never plaintext storage.
`remember_passwords` defaults to true; users can disable it in their private
preferences. CLI `--save` explicitly enables saving. Prompted passwords are
saved only when the matching attempt connects successfully. The macOS app uses
an explicit save checkbox rather than the legacy tray's remember preference.
Its Keychain entries use the same account identity and base64 value encoding as
the Go client, so app and CLI share passwords. A stored password
can still be used when remembering newly prompted passwords is disabled;
remove it with `fortix password clear <id>` or the tray profile's **Forget saved
password** entry if that is not desired.

Secrets necessarily exist in client and helper memory, and in pinentry and
openfortivpn memory when that backend is used,
and traverse local sockets in plaintext protected by OS access controls.
Go strings cannot guarantee cryptographic memory erasure. A process running
as the desktop user may access that user's keychain subject to OS policy;
root can inspect process memory and intercept credentials. fortix does not
protect against a compromised desktop account or root.

Gateway trust preserves the upstream **OR** semantics: a valid system chain
and hostname, **or** an exact SHA-256 pin over the leaf certificate's DER bytes.
It is not a public-key pin or strict pinning layered on top of PKI. A valid PKI
certificate remains accepted even if the saved pin differs. Conversely, a
matching pin can accept invalid PKI, including expiry or hostname failure.
Native requires TLS 1.2 or later and applies the identical verifier on every
connection, including config/tunnel and fresh-connection logout. Trust rejection
precedes transmission of credentials on that connection.

When both trust paths fail, the rejected certificate triggers explicit
confirmation of its SHA-256 digest, subject, and issuer. The `trust` operation only accepts the last rejected digest
captured by the helper for that profile. Verify it independently before
confirmation. Displaying an identity does not authenticate it. CLI `--yes`
skips the human dialog, not the digest binding. Pins are helper-owned and set
only through `trust` with the captured digest. `profile add` preserves an
existing pin only when the gateway host and port are unchanged, and ignores the
submitted `trusted_cert`. Changing either gateway field clears the stored pin. Removing a profile and
adding it again clears its pin; group members can perform that reset.

## Network ownership and recovery

```mermaid
flowchart LR
    Attempt[Attempt and link identity] --> Apply[Journal and apply owned resources]
    Apply --> Stop[Stop transport]
    Stop --> Cleanup[Remove verified owned resources]
    Cleanup --> Clean[Disconnected and clean]
    Cleanup --> Dirty[Failure or pending cleanup]
```

Custom routes are checked against active/configured routes, existing routes,
and connected subnets. Duplicate negotiated IPv4 addresses and conflicting full
tunnels are rejected. Native journals its link identity before configuration and
configures an unnumbered link using only the usable negotiated local IPv4 address.
The gateway-advertised PPP peer is discarded, even when missing or invalid, and
never becomes a host endpoint or route. macOS repeats the local address in both
`ifconfig` endpoint positions; Linux assigns a local `/32` without a peer.
Connected-network collisions, the TLS gateway address, other tunnels' reserved
prefixes or local addresses, and live non-default routes report `CONFLICT`.
Only the same registered macOS link's verified local `/32` is exempt during an
identical configuration retry or when covered by a broader selected route; this
kernel route is not required, journaled or removed. Linux has no peer-route
exemption, and partial activation retries do not duplicate the address add.
Existing journals with a distinct `peer_ip` still recover using link identity
and the local address. Native reserves negotiated destinations before mutation.
The helper verifies the kernel link and negotiated local IP before applying
routes or split DNS;
mismatches report `INTERFACE_MISMATCH`. Openfortivpn route-failure observations
from stdout and stderr, including existing-route clashes, fail the attempt.
It can install pushed routes before detection, so transient changes are possible.

Gateway mode rejects default and split-default routes. Native full mode without
split routes, or with pushed defaults, installs two owned IPv4 `/1` routes and a
physical-link exception for the actual gateway IPv4 address. It preserves the
physical default and does not promise all traffic uses the VPN when more-specific
routes exist. Openfortivpn full mode follows upstream routing without this
helper-synthesized fallback. Only one full tunnel can be reserved at once.
Split DNS affects only the configured profile domains, not every pushed suffix
or every DNS query; Linux uses listed routing-only domains, not a global `~.`.

Each attempt journals backend and owned resource identity, not secrets. External
attempts record process identity; recovery compares start identity before acting
on PIDs. Native attempts record link identity and never signal a helper PID as
if it were a VPN child. Recovery removes only resources whose recorded identity
still matches, not a new interface reusing an old name. macOS resolver files have ownership markers;
foreign files are not overwritten and changed content is preserved during
cleanup. Linux split DNS uses systemd-resolved's per-link settings. Cleanup
errors are failures, not proof that the host was restored. Failed cleanup keeps
reservations and pending state rather than advertising a clean stop.

CLI `down`, including `--all`, and the macOS app wait for snapshots showing
all target generations disconnected, unwanted, and clean, bounded to 30 seconds.
The local `down` result still only acknowledges the request. Timeout, helper
loss, cleanup failure, missing targets, or a competing start cannot prove a clean
host. Quitting a desktop client does not stop helper-owned tunnels, and a clean
local stop does not prove that best-effort remote logout succeeded.

IPv6 routing is not handled. `preserve_lan` narrows gateway-pushed native routes
around physical local networks; it never removes routes another VPN owns and adds
no routes of its own. There is no kill switch. fortix
cannot guarantee that every application sends DNS or traffic through the VPN,
or that another network manager will not change routes while a tunnel runs.
Authentication rejection and certificate changes do not trigger automatic
transport retry loops. Reconnecting the tray socket is distinct from restarting
a VPN session and does not generate new authentication attempts by itself.

## Android app

The Android app has no helper and no root. The system's `VpnService` grants it the
tunnel after one consent, only the system can bind that service, and the native
backend runs inside the app's own sandbox.

- **Password:** it is held in memory while the VPN runs, to sign in again after a drop.
  When saved, it is encrypted with AES-256-GCM in the app's private
  storage. The key is generated in the Android Keystore and cannot leave the phone,
  app data is excluded from backups, and an entry is bound to its profile. It does
  not ask for the screen lock, because reconnects also happen while the phone is
  locked: someone who controls an unlocked or rooted phone can use the VPN.
- **When it is dropped:** when you choose **Forget password**, when the gateway rejects it, when the gateway, port, realm
  or username changes, when a different certificate is trusted after it has worked, and
  when the profile is deleted.
- **Certificates:** the phone's current system authorities are trusted, not ones a user
  installed. Any other certificate stops the connection before a credential is sent, until you
  confirm its fingerprint. Pins in imported files are
  ignored.
- **DNS:** while the VPN is on, listed domains are sent only to the VPN's servers and fail
  while it is reconnecting. When it carries all traffic, so are all other names. This does
  not hold when Android's Private DNS is set to a provider, which then receives every name
  (the app warns), when a gateway names no DNS server in full routing, or after the VPN ends.
- **Connection log:** holds states, networks and error messages, never credentials or
  traffic, and leaves the phone only when you share it.

Release APKs are signed with one key; Android refuses an update signed by another.

## iOS app

The iOS app has no published build; you sign it with your own Apple developer team. The
tunnel runs in a packet tunnel extension that only the system starts. The rules above for
dropping a password, certificates and the connection log apply too, with these differences:

- **Password:** a saved one is a keychain entry that only the app and its extension can
  read, on this device only, after the first unlock since a restart. It is bound to the
  gateway, port, realm and username.
- **Certificates:** Apple's verifier decides, so it also accepts authorities that the user
  or a device administrator installed and trusted.
- **Routes:** the app asks iOS to prefer the VPN's routes over the local network's, as
  Android always does. As on Android and the desktop, `preserve_lan` (on by default) still
  keeps the network you are on out of the routes a gateway sends. A hostile Wi-Fi network
  that uses part of such a range, at most a /16, can therefore receive traffic for that
  part; a broader one is refused. **My list** has no such exception, and neither has
  **All traffic** unless the gateway limits it to its own list.
- **DNS:** the system sends listed domains, or all names when the VPN carries all traffic,
  to the VPN's servers.

## Threat model and diagnostics

In scope are unauthorized local socket callers, ambiguous or malicious protocol
input, path traversal and symlink attacks, arbitrary option injection, unsafe
privileged executable paths, stale credential replies, and accidental secret
exposure through diagnostics. Tests use temp-directory paths and injected
runners rather than real VPNs or privileged host changes.

Out of scope are hostile root, an already compromised authorized user, malicious
or vulnerable third-party VPN/PPP/OS components, compromised release/build inputs,
gateway-admin misconfiguration, and remote traffic confidentiality beyond the
VPN protocol and gateway configuration. Group-wide profile control is an
explicit trust decision, not tenant isolation.

Root log files remain private `0600` files in a `root:root 0700` directory.
Live log events are sent only to clients that explicitly subscribe to logs,
not to ordinary state subscribers. The tray requests at most 500
redacted lines through the helper and opens a `0600` copy in a private user
temporary directory. These snapshots remain until the tray exits normally;
an abrupt termination may leave copies, so treat them as sensitive diagnostics.

Native authentication failures use fixed diagnostics, never gateway-supplied
error text. The reply-shape log records only HTTP status class, close flag,
cookie count, normalized `ret`, tokeninfo class, and sorted recognized field
names; it never includes field values or `chal_msg`. Unparseable headers and
unsolicited bytes before continuation log only fixed markers. Cross-user answers
are refused: only the initiating UID or root can answer, cancel, or trust an attempt.
Per-profile logs are bounded and redacted, but gateway metadata, usernames,
addresses, and non-secret diagnostics can still be sensitive. Review logs
before sharing them. Never submit passwords, real gateway details, tokens,
keychain exports, or unredacted packet captures in an issue.

## Reporting vulnerabilities

Use GitHub's private vulnerability reporting for
[github.com/avhn/fortix](https://github.com/avhn/fortix): open the repository's
**Security** tab and choose **Report a vulnerability** to create a private
security advisory. Do not disclose an exploitable defect in a public issue.
If private reporting is unavailable, request a private contact through an issue
without including exploit details or secrets. Include affected versions,
platform, an isolated reproduction using placeholders, expected versus actual
behavior, and the impact. No response-time or remediation guarantee is implied.
