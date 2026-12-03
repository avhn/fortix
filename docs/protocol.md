# Protocols

fortix has two separate protocols: the local control socket used by desktop
clients, and the remote TLS/PPP protocol used by the native backend. Selecting
openfortivpn delegates the remote protocol to that separate executable; both
backends expose the same helper-owned lifecycle to clients.

## Local control socket

```mermaid
sequenceDiagram
    participant Client
    participant Helper
    Client->>Helper: hello
    Helper->>Client: result with protocol version
    Client->>Helper: subscribe
    Helper->>Client: result
    Client->>Helper: status
    Helper->>Client: authoritative snapshots
    Client->>Helper: up or down
    Helper->>Client: request result
    Helper-->>Client: state, challenge, cert, optional log events
```

The socket is Unix-domain, not a TCP listener. It is `/var/run/fortix/fortix.sock`
on macOS or `/run/fortix/fortix.sock` on Linux, owned `root:fortix 0660` and
protected by kernel peer credentials. Root or fortix group membership authorizes
machine-wide profile management. See [security](security.md) for the boundary.

Records are newline-delimited UTF-8 JSON objects, at most 64 KiB including the
newline. Incomplete, oversized, duplicate-key, unknown-field, null, and malformed
records are rejected. Request `id` is a nonempty correlation string, at most
128 bytes. Results have `type: result`, that `id`, and `ok`; failures carry
`error.code` and `error.message`, while success may carry operation-specific
`data`. Results and asynchronous events share one ordered stream, so clients
must continuously read and correlate replies rather than treating the next
record as their result.

`hello` identifies the client binary version; the helper reports protocol version
`1`, which is separate from profile `schema_version: 1`. `subscribe` requests
state notifications and optionally `logs: true`. Follow subscription with a
fresh `status` snapshot so missed history is not mistaken for current state.

| Operation | Arguments beyond `id` and `op` |
| --- | --- |
| `hello` | Optional client `version` |
| `subscribe` | Optional `logs` boolean |
| `profile.list`, `status` | None |
| `profile.get`, `profile.delete`, `up` | `profile` ID |
| `profile.put` | Inline `profile_json` object |
| `down` | `profile`, or `all: true`, never both |
| `answer` | `challenge_id` and `secret` |
| `cancel` | `challenge_id` |
| `trust` | `profile` and helper-captured `digest` |
| `logs` | `profile` and optional `lines` (up to 500) |

Secrets belong only in live `answer` requests, never profile JSON, diagnostic
examples, or logs. Challenge replies are attempt-bound and authorized to the
initiating UID or root. All clients use the shared secret-record size limit,
including native sessions. A submitted pin cannot be set through `profile.put`.

Events use `type` equal to `state`, `challenge`, `cert`, or `log`, plus `profile`
and `attempt`. State adds `state`, `detail`, `wanted`, `initiated`, and
`cleanup_pending`, and may include an error `code`. Challenge adds
`challenge_id`, `kind`, and `prompt`; cert adds `digest`, `subject`, and `issuer`;
log adds a redacted `line`. Old attempts cannot answer a current challenge.
Reconnecting clients discard stale state, resubscribe, and refresh snapshots;
they must not replay `up`, trust, or secret-bearing mutations automatically.

### Disconnect completion

```mermaid
flowchart LR
    Down[down request] --> Ack[Accepted, not complete]
    Ack --> Stop[Stop transport and clean owned resources]
    Stop --> Snapshot[Read status for original target attempts]
    Snapshot --> Clean[Disconnected, unwanted, no pending cleanup]
    Snapshot --> Failure[Changed attempt, failure, helper loss, or timeout]
```

The helper's `down` operation remains asynchronous. CLI `down`, the Go client's
`WaitStopped`, and the macOS client's `down` verify status rather than treating
an acknowledgement or teardown log as proof. Subscribe before stopping and
capture every target's attempt. Completion requires all selected targets to
remain in that generation, with `state: disconnected`, `wanted: false`, and
`cleanup_pending: false`. Cleanup failures, missing targets, competing starts,
helper loss, and deadline expiry are errors. The clients cap the wait at
30 seconds; CLI `--all` uses one overall budget, not one budget per profile.
A timeout does not prove that the host is clean or cancel already accepted work.

## Native gateway exchange

```mermaid
sequenceDiagram
    participant Native as Native backend
    participant Gateway as Gateway
    Native->>Gateway: Verified TLS connection A
    Native->>Gateway: POST /remote/logincheck with password form
    Gateway->>Native: Login reply or continuation fields
    Native->>Gateway: POST /remote/logincheck with reqid, token fields, magic, and ftmpush=1 or code/code2
    Gateway->>Native: Pending, accepted, rejected, or expired reply
    Gateway->>Native: SVPNCOOKIE after successful authentication
    Native->>Gateway: GET /remote/index
    Native->>Gateway: GET /remote/fortisslvpn
    Native->>Gateway: Close A, establish verified TLS B
    Native->>Gateway: GET /remote/fortisslvpn_xml
    Native->>Gateway: GET /remote/sslvpn-tunnel, Host sslvpn, on B
    Gateway-->>Native: Binary PPP frames on B
    Native->>Gateway: Best-effort GET /remote/logout on fresh verified TLS
```

Native supports password login and FortiToken continuation over verified TLS,
with optional realm. The initial form supplies `username`, `credential`, `realm`,
and `ajax=1`. A continuation posts `username`, `realm`, `reqid`, and any `polid`,
`grp`, `portal`, and `peer` fields, plus `ftmpush=1` for one push or `code`,
empty `code2`, and `magic` for a typed code. Redirects are not followed and
credentials are never replayed through another backend.

Bounded HTTP responses accept only `identity` content coding. Every
`Content-Encoding` field is checked case-insensitively, ignoring HTTP whitespace
around each comma-separated token and skipping empty elements. If present,
`Transfer-Encoding` must be one `chunked` value with no `Content-Length` field.
Identical repeated `Content-Length` fields count as one. Invalid lengths,
including comma-separated values in a single field, are rejected before
classification, as are unsupported codings and other invalid transfer framing.
If all login header fields were parsed, they can still supply a cookie for
logout even when HTTP response parsing fails.

Success requires HTTP 200 and one usable `SVPNCOOKIE` in the response headers,
without duplicates. The cookie must contain nonempty cookie-octets, optionally
wrapped in one matched quote pair, and preserves that quoting when sent back.
Only SP and HTAB are trimmed around cookie and attribute names and values.
`Expires` uses the tolerant RFC 6265 cookie-date parser. A valid gateway `Date`
is exactly one field whose entire value, after trimming SP and HTAB, is one
strict HTTP-date (IMF-fixdate, RFC 850, or asctime). A nonempty cookie is expired
and never sent if `Max-Age` is nonpositive or `Expires` is at or before that
`Date`. Without a valid `Date`, `Expires` is checked for syntax only. The client
clock is never used to classify expiry or recheck it before sending.
An empty value (quoted or unquoted) is a clearing directive regardless of expiry,
`Domain`, or `Path`. Malformed or duplicate expiry attributes still reject the
reply, as do `Max-Age` and `Expires` that give conflicting expiry decisions when
`Date` is valid.
For a nonempty cookie, `Domain`, if present, must match the configured
gateway host case-insensitively, ignoring one leading dot. DNS suffixes must
match at a label boundary; IP literals must match exactly. `Path`, if present,
must be `/`, `/remote`, or `/remote/`. An out-of-scope cookie is never sent,
including for logout. Any `SVPNCOOKIE` in a `Set-Cookie` trailer rejects the
reply. For a reply carrying a usable cookie, commas, ampersands, CR, and LF
delimit segments throughout the bounded body.
Each segment is trimmed of ASCII whitespace and any leading UTF-8 BOMs. The key
is the text before the first `=`, matched case-insensitively after trimming ASCII
whitespace around it. A `tokeninfo`, `reqid`, `magic`, `polid`, `chal_msg`, or
`challenge` field, or a bare `challenge` segment, rejects the reply. `ret` may be
absent or appear once with value exactly `1` after segment trimming. Other
segments are inert, with no field-count or duplicate-key limit. This allows
ordinary redirect parameters and HTML markup without exempting any part of the
body from the scan.

Parsed headers and trailers are considered together for duplicate detection and
cleanup. On rejection, exactly one distinct usable cookie value is used only for
one best-effort `GET /remote/logout`, even if repeated or found only in a trailer.
No logout is attempted if multiple distinct usable values make the session
ambiguous. A rejected reply never allocates a tunnel. Without a usable cookie,
the strict parser skips leading ASCII whitespace and one leading UTF-8 BOM before
parsing each segment and still matches keys case-sensitively. Explicit rejection
maps to password, code, or push errors, and valid challenge fields permit only the
matching continuation. An HTTP 401 with a `<form` start tag (case-insensitive,
followed by ASCII whitespace, `>`, or `/`) is an unsupported challenge. Malformed
or unsupported shapes fail closed.

Push is sent at most once per explicit connect and is not automatically retried.
An accepted push cookie ends the human approval wait and starts the negotiation
budget before allocation. At most two code submissions are made per attempt.
Continuation reuses the login socket, or opens a fresh verified TLS connection
to the recorded peer before its first write. Unsolicited bytes before a
continuation are an invalid gateway reply. A failed write is never replayed.
No login cookie or reply body is logged.

Fixed user-visible failures include `authentication rejected`, `second-factor
code rejected`, `push not approved; reconnect in prompt mode to enter a code`,
`second-factor session expired; reconnect`, `invalid gateway reply`, and `gateway
refused sign-in`. Gateway response text is not included.

TLS requires at least 1.2. Every connection accepts either valid system PKI and
hostname or the explicitly trusted leaf DER SHA-256 digest. The login connection
is checked before credentials are sent. The pin is an alternative trust path,
not an additional restriction; see [certificate trust](profiles.md#certificate-trust-and-import).

The XML response contains bounded fallback address/DNS metadata and IPv4 split
routes. IPCP supplies the authoritative local IPv4 address and negotiated DNS;
XML DNS is fallback only. Advertised suffixes never automatically become managed
split domains. HTTP headers are capped at 32 KiB, login bodies at 16 KiB, and
XML bodies at 256 KiB, with additional nesting and entry limits. Gateway body
text is not exposed in authentication errors.

### Tunnel framing and PPP

| Frame component | Encoding |
| --- | --- |
| Total length | Big-endian unsigned 16-bit, payload length plus 6 |
| Marker | Big-endian `0x5050` |
| Payload length | Big-endian unsigned 16-bit |
| Payload | PPP protocol field and packet, without HDLC framing |

The frame decoder rejects empty payloads, bad markers, mismatched lengths, and
truncation. The maximum representable payload is 65,529 bytes; PPP enforces its
smaller negotiated MRU. The default offered MRU is 1,354 bytes.

PPP implements LCP (`0xc021`), IPCP (`0x8021`), and IPv4 (`0x0021`), using bounded
configure retries, echo keepalives, and termination. LCP negotiates MRU and magic
number and rejects protocol/address-control compression, PPP authentication,
and unsupported compression options. IPCP negotiates address option 3 and DNS
options 129/131. It does not implement PAP, CHAP, or IPv6 tunnel traffic.

Native allocates an owned `utun` device on macOS or a Linux TUN device through
`/dev/net/tun` with `IFF_TUN | IFF_NO_PI`. No pppd is launched. The helper records
link identity, configures the IPv4 address and MTU, checks/reserves routes, and
applies split DNS before enabling packet forwarding. Non-IPv4 packets are not
forwarded. See [routing policy](profiles.md#routes-and-dns-behavior).

Stopping cancels forwarding, attempts bounded PPP termination and remote logout,
and performs owned-resource cleanup before reporting clean disconnection.
Remote logout is best effort: local cleanup success is not proof that the
remote gateway invalidated its session. SAML, client certificates, HTML/RADIUS
form challenges, DTLS, IPv6, and compression remain unsupported.
