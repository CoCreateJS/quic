# CoCreate QUIC

`@cocreate/quic` adapts Node.js's native QUIC listener for CoCreate. Node's
HTTP/3 application implements the wire protocol, including QPACK, control
streams, SETTINGS, request and response headers, DATA streams, and GOAWAY.
CoCreate supplies TLS identities and handles HTTP request semantics through
`@cocreate/http`.

## Optional runtime capability

HTTP/3 is opt-in. Configure `http3.enabled: true` to request it. The application
checks for `node:quic` at runtime and starts normally when the installed Node
binary lacks QUIC support or the activation flag. HTTP/1.1 and HTTP/2 remain
available in either case. CoCreate never falls back to another QUIC provider.

Node.js 26.15.0 includes the native HTTP/3 API in its source. A runtime must be
compiled with QUIC support and started with `--experimental-quic` to expose it.
For example, launch the server with:

```sh
node --experimental-quic src/index.js
```

Stock Node.js binaries may not include the QUIC build feature. Runtime detection
does not require separate CoCreate application bundles.

## Configuration

Enable HTTP/3 explicitly and select the host certificates through CoCreate TLS:

```js
http3: {
  enabled: true,
  hosts: {
    'example.com': 'organization-uuid',
    'api.example.com': 'organization-uuid'
  }
}
```

`hosts` maps each SNI hostname to its organization UUID. A single-host server
can instead set `http3.host`; CoCreate uses the server's `organizationId`.
Certificates and private keys are passed to Node in memory. The QUIC listener
binds UDP on the configured HTTPS port, so HTTPS over TCP and HTTP/3 over UDP
can use the same port number. CoCreate's general UDP module does not own or
bind the QUIC socket.

Host objects can specify `certificateHost` to share a certificate, `port` for
the HTTPS origin port, and `authoritative: false` to exclude the origin.
Node selects exact SNI names and one default certificate. Configured wildcard
names that share the default certificate cover a single DNS label.

Certificate renewal updates every context that uses the renewed certificate.
QUIC drains and restarts the listener to reapply its complete TLS and origin
configuration. During that interval, HTTPS clears its HTTP/3 advertisement.
`startTimeoutMs`, `gracePeriodMs`, and `forceTimeoutMs` bound the three phases
and default to 10,000, 10,000, and 1,000 milliseconds, respectively. HTTP
also applies `startTimeoutMs` to its initial certificate lookup. TLS 0-RTT
is disabled on CoCreate QUIC listeners.

## HTTP/3 scope

Node handles HTTP/3 framing, control streams, QPACK, SETTINGS, and transport
flow control. CoCreate adapts each request and response to its existing
authorization, filesystem routing, application execution, and streaming paths.
Node does not implement server push or higher-level request routing. Its
extended CONNECT setting does not provide a WebSocket or WebTransport adapter;
CoCreate's existing WebSocket upgrade path remains TCP-only. HTTP/3 support is
not advertised for those features.

## Development

Run `npm test` for unit tests and `npm run build` to create the module bundle.
The tests exercise graceful fallback and stream adaptation on standard Node.
Real HTTP/3 interoperability tests require a QUIC-enabled Node build running
with `--experimental-quic`.
