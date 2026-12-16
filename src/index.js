import { EventEmitter } from 'node:events';
import { lookup } from 'node:dns/promises';
import { dotNotationToObject } from '@cocreate/utils';

const DEFAULT_QUIC_CONFIG = {
    enabled: true,
    proxy: [
        {
            execute: 'db.object.read',
            array: 'servers',
            filter: {
                query: {
                    uuid: '$server.id',
                    'state.isProxy': false,
                    'primary.status': 'running'
                },
                limit: 1
            }
        },
        {
            execute: 'db.object.read',
            array: 'servers',
            filter: {
                query: {
                    'state.isProxy': false,
                    'state.isDNS': false,
                    'primary.status': 'running'
                },
                sort: [{ key: 'uuid', direction: 'asc' }],
                limit: 0
            }
        }
    ]
};

async function within(operation, milliseconds, message) {
    let timer;
    try {
        return await Promise.race([
            operation,
            new Promise((_, reject) => {
                timer = setTimeout(() => reject(new Error(message)), milliseconds);
            })
        ]);
    } finally {
        clearTimeout(timer);
    }
}

function timeoutMs(value, fallback) {
    return Number.isFinite(value) && value >= 0 && value <= 2147483647 ? value : fallback;
}

const EXPECTED_UNAVAILABLE_CODES = new Set([
    'ERR_MODULE_NOT_FOUND',
    'ERR_UNKNOWN_BUILTIN_MODULE',
    'ERR_QUIC_NOT_AVAILABLE',
    'ERR_QUIC_DISABLED'
]);
const ROUTE_HEADER = 'x-cocreate-quic-route';

function quicConfig(server) {
    return dotNotationToObject(structuredClone(server?.config?.get?.('quic') || {}), structuredClone(DEFAULT_QUIC_CONFIG));
}

async function loadNativeQuic() {
    if (process.features?.quic === false) return null;
    try {
        return await import(/* webpackIgnore: true */ 'node:quic');
    } catch (error) {
        if (EXPECTED_UNAVAILABLE_CODES.has(error?.code)) return null;
        throw error;
    }
}

function formatAddress(address, port) {
    const host = String(address || '0.0.0.0');
    if (host.startsWith('[')) return `${host}:${port}`;
    return `${host.includes(':') ? `[${host}]` : host}:${port}`;
}

export async function* resolveProxyDestinations(server, proxy) {
    for (const query of proxy) {
        const response = await server.db.execute(query);
        if (response?.success === false || response?.error?.length) throw new Error('QUIC routing query failed.');
        yield* response.object || [];
    }
}

async function relay(readable, writable, ondrain) {
    const writer = writable.writer;
    for await (const batch of readable) {
        for (const chunk of batch) {
            while (!writer.writeSync(chunk)) {
                const drain = ondrain(writer);
                if (drain === null) throw new Error('QUIC stream closed before drain.');
                await drain;
            }
        }
    }
    await writer.end();
}

class QuicListener extends EventEmitter {
    constructor(nativeQuic, server, port, options = {}, config = DEFAULT_QUIC_CONFIG) {
        super();
        this.nativeQuic = nativeQuic;
        this.config = config;
        this.server = server;
        this.requestedPort = port;
        this.options = { ...options };
        this.handlers = {};
        this.endpoint = null;
        this.sessions = new Set();
        this.active = false;
        this.optional = true;
        this.starting = null;
        this.stopping = null;
        this.closed = false;
        this.lastStart = {};
        this.renewals = Promise.resolve();
        this.stopVersion = 0;
        this.cordoned = Boolean(server.state?.isCordon || server.state?.isCordoned);
    }

    get listening() {
        return this.active && this.endpoint?.listening !== false && !this.endpoint?.closing && !this.endpoint?.destroyed;
    }

    get address() {
        return this.endpoint?.address;
    }

    get port() {
        return this.address?.port ?? this.requestedPort;
    }

    get connections() {
        return this.sessions.size;
    }

    getDiagnostics() {
        return {
            available: true,
            listening: this.listening,
            address: this.address,
            sessions: this.sessions.size,
            endpoint: this.endpoint?.stats
        };
    }

    setOptions(options = {}) {
        this.options = { ...this.options, ...options };
        return this;
    }

    handle(handlers = {}) {
        this.handlers = { ...this.handlers, ...handlers };
        return this;
    }

    async start(options = {}) {
        while (this.stopping) await this.stopping.catch(() => {});
        if (this.listening) return this;
        if (this.starting) return this.starting;
        if (this.endpoint) {
            await this.stopEndpoint().catch(() => {});
            return this.start(options);
        }

        const settings = { ...this.options, ...options };
        const port = Number(settings.port ?? this.requestedPort);
        if (!Number.isInteger(port) || port < 0 || port > 65535) {
            const error = new RangeError(`Invalid QUIC port: ${settings.port ?? this.requestedPort}`);
            this.reportError(error);
            throw error;
        }

        const address = settings.address || this.server?.localIp || '0.0.0.0';
        const endpointOptions = { ...(settings.endpoint || {}) };
        endpointOptions.address ??= formatAddress(address, port);
        const nativeOptions = { ...settings, endpoint: endpointOptions };
        delete nativeOptions.address;
        delete nativeOptions.port;
        delete nativeOptions.gracePeriodMs;
        delete nativeOptions.startTimeoutMs;
        delete nativeOptions.forceTimeoutMs;
        nativeOptions.enableEarlyData = false;

        this.lastStart = { ...options };
        const sessions = this.sessions = new Set();
        let abandoned = false;
        const listener = this;
        nativeOptions.onerror = error => listener.reportError(error);
        nativeOptions.onheaders = function onheaders(headers) {
            if (abandoned || listener.sessions !== sessions) return;
            return listener.dispatchStream(this, headers);
        };
        const pending = Promise.resolve().then(() => this.nativeQuic.listen(session => {
            if (this.cordoned || abandoned || this.sessions !== sessions) {
                Promise.resolve(session.closed).catch(() => {});
                session.destroy?.();
                return;
            }
            this.trackSession(session, sessions);
        }, nativeOptions)).then(async endpoint => {
            if (abandoned) {
                Promise.resolve(endpoint.closed).catch(() => {});
                await endpoint.destroy?.();
            }
            return endpoint;
        });

        this.starting = within(pending, timeoutMs(settings.startTimeoutMs, 10000),
            'Native QUIC startup timed out.')
            .then(endpoint => {
                this.endpoint = endpoint;
                this.closed = false;
                if (endpoint.closed) {
                    endpoint.closed.then(
                        () => this.handleEndpointClosed(endpoint),
                        error => {
                            this.handleEndpointClosed(endpoint);
                            this.reportError(error);
                        }
                    );
                }
                if (this.stopping) throw new Error('Native QUIC startup was stopped.');
                if (endpoint.listening === false || endpoint.closing || endpoint.destroyed) {
                    throw new Error(`Native QUIC endpoint did not begin listening on ${endpointOptions.address}.`);
                }
                this.active = true;
                this.emit('listening');
                return this;
            })
            .catch(async error => {
                abandoned = true;
                this.active = false;
                sessions.clear();
                const endpoint = this.endpoint;
                if (endpoint && !this.stopping) {
                    try {
                        await this.destroyEndpoint(endpoint);
                    } catch (closeError) {
                        this.reportError(closeError);
                    } finally {
                        this.handleEndpointClosed(endpoint);
                    }
                }
                this.reportError(error);
                throw error;
            })
            .finally(() => { this.starting = null; });

        return this.starting;
    }

    listen(port = this.requestedPort, address = this.options.address || this.server?.localIp || '0.0.0.0', callback) {
        void this.start({ port: Number(port), address }).then(() => callback?.()).catch(() => {});
        return this;
    }

    stop({ gracePeriodMs = this.options.gracePeriodMs } = {}) {
        this.stopVersion++;
        return this.stopEndpoint(gracePeriodMs);
    }

    stopEndpoint(gracePeriodMs = this.options.gracePeriodMs) {
        if (this.stopping) return this.stopping;
        this.active = false;
        this.stopping = Promise.resolve().then(async () => {
            if (this.starting) await this.starting.catch(() => {});
            const endpoint = this.endpoint;
            if (!endpoint) return;
            try {
                await within(Promise.resolve().then(async () => {
                    await endpoint.close();
                    await endpoint.closed;
                }), timeoutMs(gracePeriodMs, 10000), 'Native QUIC graceful shutdown timed out.');
            } catch {
                await this.destroyEndpoint(endpoint);
            } finally {
                this.handleEndpointClosed(endpoint);
            }
        }).finally(() => { this.stopping = null; });
        return this.stopping;
    }

    destroyEndpoint(endpoint) {
        return within(Promise.resolve().then(async () => {
            await endpoint.destroy();
            await endpoint.closed;
        }), timeoutMs(this.options.forceTimeoutMs, 1000), 'Native QUIC forced shutdown timed out.');
    }

    close(callback) {
        const closing = this.stop();
        if (callback) closing.then(() => callback(), callback);
        return closing;
    }

    updateSNI(host, identity) {
        if (!host || !identity) return false;
        const sni = { ...this.options.sni, ...this.lastStart.sni };
        const hosts = Object.keys(sni).filter(name =>
            (sni[name].certificateHost ?? name) === host &&
            (identity.organizationId == null || sni[name].organizationId == null ||
                identity.organizationId === sni[name].organizationId));
        if (hosts.length === 0) return false;
        for (const name of hosts) {
            sni[name] = { ...sni[name], keys: [identity.key], certs: [identity.cert] };
        }
        this.setOptions({ sni });
        delete this.lastStart.sni;
        const version = this.stopVersion;
        const renew = this.renewals.catch(() => {}).then(async () => {
            // The native setter forwards identity fields only. Restart to retain
            // shared TLS settings, ORIGIN options and the default '*' identity.
            if (this.starting) await this.starting.catch(() => {});
            if (this.listening && version === this.stopVersion) {
                await this.stopEndpoint();
                if (version === this.stopVersion) await this.start(this.lastStart);
            }
        });
        this.renewals = renew;
        void renew.catch(error => this.reportError(error));
        return true;
    }

    trackSession(session, sessions) {
        sessions.add(session);
        session.onerror = error => this.reportError(error);
        Promise.resolve(session.closed).then(
            () => sessions.delete(session),
            error => {
                sessions.delete(session);
                this.reportError(error);
            }
        );
        this.emit('connection', session);
    }

    async dispatchStream(stream, headers) {
        try {
            if (this.cordoned) throw new Error('QUIC listener is cordoned.');
            const server = this.server;
            const authority = String(headers?.[':authority'] || '');
            const host = authority.startsWith('[') ? authority.slice(1, authority.indexOf(']'))
                : authority.replace(/:\d+$/, '');
            const visited = String(headers?.[ROUTE_HEADER] || '').split(',').map(value => value.trim()).filter(Boolean);
            const serverId = String(server.id || '');
            if (serverId && visited.includes(serverId)) throw new Error('QUIC routing loop detected.');
            if (visited.length >= 8) throw new Error('QUIC routing hop limit exceeded.');
            const localHeaders = { ...headers };
            delete localHeaders[ROUTE_HEADER];
            let payload = {};
            if (host) {
                const organizationId = await server.db.getOrganizationId({ host });
                payload = { host, ...(organizationId ? { organizationId } : {}) };
            }
            let config = dotNotationToObject(await server.config.query('quic') || {}, structuredClone(this.config));
            config = await server.evaluate({ executeAST: config, payload });
            if (config.enabled === false) return this.dispatchLocal(stream, localHeaders);
            for await (const destination of resolveProxyDestinations(server, config.proxy)) {
                if (this.cordoned) break;
                const destinationId = destination.serverId ?? destination.uuid;
                if (!destinationId) continue;
                const workerId = destination.workerId;
                const sameServer = destinationId === server.id;
                if (sameServer && server.state?.isProxy) continue;
                if (sameServer && (workerId == null || workerId === server.workerId)) {
                    return this.dispatchLocal(stream, localHeaders);
                }
                const port = workerId == null ? this.port : Number(destination.workerQuicPort);
                if (!Number.isInteger(port) || port < 1 || port > 65535) continue;
                if (!sameServer && !destination.host) continue;
                const hostname = sameServer ? '127.0.0.1' : `${destinationId}.${destination.host}`;
                let upstream;
                try {
                    const { address } = await lookup(hostname);
                    upstream = await this.nativeQuic.connect(formatAddress(address, port), {
                        alpn: 'h3',
                        servername: host || hostname,
                        enableEarlyData: false
                    });
                    upstream.onerror = error => this.reportError(error);
                    Promise.resolve(upstream.closed).catch(error => this.reportError(error));
                    const opened = await upstream.opened;
                    if (opened.validationErrorCode) throw new Error(opened.validationErrorReason || 'QUIC peer certificate validation failed.');
                } catch (error) {
                    this.reportError(error);
                    if (upstream) void Promise.resolve(upstream.close()).catch(error => this.reportError(error));
                    continue;
                }
                let outgoing;
                try {
                    if (this.cordoned) throw new Error('QUIC listener is cordoned.');
                    const { ondrain } = await import(/* webpackIgnore: true */ 'node:stream/iter');
                    outgoing = await upstream.createBidirectionalStream({
                        onheaders: response => stream.sendHeaders(response),
                        oninfo: response => stream.sendInformationalHeaders(response),
                        ontrailers: trailers => { stream.pendingTrailers = trailers; }
                    });
                    outgoing.onerror = error => this.reportError(error);
                    stream.ontrailers = trailers => { outgoing.pendingTrailers = trailers; };
                    const forwardedHeaders = { ...headers };
                    forwardedHeaders[ROUTE_HEADER] = [...visited, ...(serverId ? [serverId] : [])].join(',');
                    if (!outgoing.sendHeaders(forwardedHeaders, { terminal: false })) throw new Error('QUIC request headers were not sent.');
                    const relays = [relay(stream, outgoing, ondrain), relay(outgoing, stream, ondrain)];
                    try {
                        await Promise.all(relays);
                    } catch (error) {
                        outgoing.destroy(error);
                        stream.destroy?.(error);
                        await within(Promise.allSettled(relays), 1000, 'QUIC stream relay shutdown timed out.')
                            .catch(() => upstream.destroy?.(error));
                        throw error;
                    }
                } catch (error) {
                    outgoing?.destroy(error);
                    throw error;
                } finally {
                    try {
                        await within(Promise.resolve().then(() => upstream.close()), 1000,
                            'QUIC upstream session shutdown timed out.');
                    } catch (error) {
                        this.reportError(error);
                        upstream.destroy?.(error);
                        await Promise.resolve(upstream.closed).catch(() => {});
                    }
                }
                return;
            }
            throw new Error('No QUIC routing destination available.');
        } catch (error) {
            this.reportError(error);
            stream.destroy?.(error);
        }
    }

    dispatchLocal(stream, headers) {
        this.emit('stream', stream, headers);
        const handler = this.handlers.onheaders || this.handlers.stream;
        if (typeof handler !== 'function') return;
        try {
            const result = this.handlers.onheaders
                ? handler.call(stream, headers)
                : handler.call(stream, stream, headers);
            return Promise.resolve(result).catch(error => {
                this.reportError(error);
                stream.destroy?.(error);
            });
        } catch (error) {
            this.reportError(error);
            stream.destroy?.(error);
        }
    }

    handleEndpointClosed(endpoint) {
        if (this.endpoint !== endpoint || this.closed) return;
        this.endpoint = null;
        this.active = false;
        this.closed = true;
        this.sessions.clear();
        this.sessions = new Set();
        this.emit('close');
    }

    reportError(error) {
        this.server?.emit?.('quicError', error);
        if (this.listenerCount('error')) this.emit('error', error);
        else console.error('[@cocreate/quic] Native QUIC transport failed:', error);
    }
}

/** Initialize the optional native Node.js QUIC listener registry. */
export async function init(server, { loadNative = loadNativeQuic } = {}) {
    if (!server) throw new TypeError('QUIC.init requires a server instance.');
    const isWorker = server.isWorker ?? true;
    if (!isWorker) return { enabled: false, available: false, reason: 'not-worker' };
    const config = quicConfig(server);
    if (config.enabled === false) {
        return { enabled: false, available: false, reason: 'disabled' };
    }

    let nativeQuic;
    try {
        nativeQuic = await loadNative();
    } catch (error) {
        if (EXPECTED_UNAVAILABLE_CODES.has(error?.code)) {
            return { enabled: true, available: false, reason: 'runtime-unavailable' };
        }
        console.error('[@cocreate/quic] Failed to load native Node.js QUIC:', error);
        return { enabled: true, available: false, reason: 'load-failed', error };
    }

    if (typeof nativeQuic?.listen !== 'function') {
        return { enabled: true, available: false, reason: 'runtime-unavailable' };
    }

    const api = { config, enabled: true, available: true, reason: null, createServer };
    const instances = new Set();
    let cordoned = Boolean(server.state?.isCordon || server.state?.isCordoned);
    let ready = false;
    let pending = Promise.resolve();
    const serialize = action => {
        const next = pending.then(action);
        pending = next.catch(() => {});
        return next;
    };
    const start = () => {
        ready = true;
        return serialize(async () => {
            await Promise.allSettled([...instances].map(instance => instance.start()));
        });
    };
    const onCordon = ({ value }) => {
        cordoned = Boolean(value);
        for (const instance of instances) instance.cordoned = cordoned;
    };
    const shutdown = async () => {
        const results = await Promise.allSettled([...instances].map(instance => instance.stop()));
        for (const result of results) {
            if (result.status === 'rejected') console.error('[@cocreate/quic] Failed to close QUIC endpoint:', result.reason);
        }
    };

    function createServer(port, options = {}) {
        const key = Number(port);
        if (!Number.isInteger(key) || key < 0 || key > 65535) throw new RangeError(`Invalid QUIC port: ${port}`);
        if (api[key]) return api[key];
        const listener = new QuicListener(nativeQuic, server, key, options, config);
        listener.cordoned = cordoned;
        instances.add(listener);
        Object.defineProperty(api, key, { value: listener, enumerable: true, configurable: true });
        if (ready) void serialize(() => listener.start()).catch(() => {});
        return listener;
    }

    async function refreshCertificate(host, identity) {
        const authority = String(host || '').trim().toLowerCase();
        const domain = authority.startsWith('[') ? authority.slice(1, authority.indexOf(']'))
            : authority.indexOf(':') === authority.lastIndexOf(':') ? authority.replace(/:\d+$/, '') : authority;
        if (!domain) return false;
        const updates = [...instances]
            .filter(listener => listener.updateSNI(domain, identity))
            .map(listener => listener.renewals);
        // The updated identities remain configured if the optional listener
        // fails to rebind. Restart failures are reported by the listener.
        await Promise.allSettled(updates);
        return updates.length > 0;
    }

    Object.defineProperties(api, {
        start: { value: start },
        close: { value: shutdown },
        stop: { value: shutdown },
        refreshCertificate: { value: refreshCertificate }
    });
    if (typeof server.on === 'function') {
        server.on('state.cordon', onCordon);
        server.on('server.ready', start);
    } else {
        ready = true;
    }
    (server.shutdownHandlers ??= new Set()).add(async () => {
        cordoned = true;
        for (const instance of instances) instance.cordoned = true;
        server.off?.('state.cordon', onCordon);
        server.off?.('server.ready', start);
        await serialize(shutdown);
    });
    return api;
}

export default { init };
