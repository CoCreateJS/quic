# CoCreate QUIC

`@cocreate/quic` provides port-keyed HTTP/3 listeners backed by QUIC. The
implementation uses `@http3-server/server` because the current Node runtime
does not provide an enabled `node:quic` API. QUIC owns its UDP endpoint; leave
the matching `server.udp[port]` socket unbound to avoid a duplicate bind.

```js
server.quic = await (await import('@cocreate/quic')).default.init(server);
const h3 = server.quic.createServer(443, {
  certificateFile: '/path/fullchain.pem',
  privateKeyFile: '/path/private-key.pem'
});
h3.handle({ stream: async request => new Response(`HTTP/3 ${request.url}`) });
h3.listen(443, '0.0.0.0');
```

`createServer(port, options)` creates and registers an unbound listener. The
instance exposes the HTTP/3 server API (`handle`, `start`, `stop`) plus
`listen`/`close` aliases for CoCreate listener lifecycle integration. QUIC and
TCP may use the same numeric port because they use UDP and TCP respectively.

The HTTP/3 provider currently accepts certificate and private-key file paths.
Supply certificate paths from the deployment's TLS configuration. Its QUIC
socket is provider-owned; CoCreate UDP remains available for other datagrams
and must not bind the same address/port while this listener is active.

## Development

Run `npm test` for the module tests and `npm run build` to create the Node.js
bundle.
