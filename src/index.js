import { EventEmitter } from 'node:events';

const EXPECTED_UNAVAILABLE_CODES = new Set([
    'ERR_MODULE_NOT_FOUND',
    'ERR_UNKNOWN_BUILTIN_MODULE',
    'ERR_QUIC_NOT_AVAILABLE',
    'ERR_QUIC_DISABLED'
]);

function http3Config(server) {
    return server?.config?.get?.('http3') || {};
}

function http3Enabled(server, config = http3Config(server)) {
    return config.enabled === true || server?.config?.get?.('http3.enabled') === true;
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
    const host = String(address || process.env.BIND_IP || '0.0.0.0');
    if (host.startsWith('[')) return `${host}:${port}`;
    return `${host.includes(':') ? `[${host}]` : host}:${port}`;
}

class QuicListener extends EventEmitter {
    constructor(nativeQuic, server, port, options = {}) {
        super();
        this.nativeQuic = nativeQuic;
        this.server = server;
        this.requestedPort = port;
        this.options = { ...options };
        this.handlers = {};
        this.endpoint = null;
        this.sessions = new Set();
        this.listening = false;
        this.optional = true;
        this.starting = null;
        this.stopping = null;
        this.closed = false;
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
        if (this.stopping) await this.stopping;
        if (this.listening) return this;
        if (this.starting) return this.starting;

        const settings = { ...this.options, ...options };
        const port = Number(settings.port ?? this.requestedPort);
        if (!Number.isInteger(port) || port < 0 || port > 65535) {
            const error = new RangeError(`Invalid QUIC port: ${settings.port ?? this.requestedPort}`);
            this.reportError(error);
            throw error;
        }

        const address = settings.address || process.env.BIND_IP || '0.0.0.0';
        const endpointOptions = { ...(settings.endpoint || {}) };
        endpointOptions.address ??= formatAddress(address, port);
        const nativeOptions = { ...settings, endpoint: endpointOptions };
        delete nativeOptions.address;
        delete nativeOptions.port;
        delete nativeOptions.gracePeriodMs;

        const listener = this;
        nativeOptions.onerror = error => listener.reportError(error);
        nativeOptions.onheaders = function onheaders(headers) {
            return listener.dispatchStream(this, headers);
        };

        this.starting = Promise.resolve()
            .then(() => this.nativeQuic.listen(session => this.trackSession(session), nativeOptions))
            .then(endpoint => {
                this.endpoint = endpoint;
                this.closed = false;
                if (endpoint?.closed && typeof endpoint.closed.then === 'function') {
                    endpoint.closed.then(
                        () => this.handleEndpointClosed(endpoint),
                        error => this.handleEndpointError(endpoint, error)
                    );
                }
                if (endpoint?.listening === false) {
                    throw new Error(`Native QUIC endpoint did not begin listening on ${endpointOptions.address}.`);
                }
                this.listening = true;
                this.emit('listening');
                return this;
            })
            .catch(error => {
                this.listening = false;
                this.reportError(error);
                throw error;
            })
            .finally(() => { this.starting = null; });

        return this.starting;
    }

    listen(port = this.requestedPort, address = this.options.address || process.env.BIND_IP || '0.0.0.0', callback) {
        void this.start({ port: Number(port), address }).then(() => callback?.()).catch(() => {});
        return this;
    }

    async stop({ gracePeriodMs = 10000 } = {}) {
        if (this.stopping) return this.stopping;
        this.listening = false;
        this.stopping = Promise.resolve().then(async () => {
            let timeout;
            let endpoint;
            try {
                if (this.starting) await this.starting;
                endpoint = this.endpoint;
                this.listening = false;
                if (!endpoint) return;
                const closed = Promise.resolve().then(async () => {
                    await endpoint.close();
                    await endpoint.closed;
                });
                const deadline = new Promise(resolve => {
                    timeout = setTimeout(() => resolve(false), Math.max(0, Number(gracePeriodMs) || 0));
                });
                if (!await Promise.race([closed.then(() => true), deadline])) {
                    endpoint.destroy?.();
                }
            } catch (error) {
                endpoint?.destroy?.();
                throw error;
            } finally {
                clearTimeout(timeout);
                this.listening = false;
                if (this.endpoint === endpoint && endpoint) this.handleEndpointClosed(endpoint);
                this.stopping = null;
            }
        });
        return this.stopping;
    }

    close(callback) {
        const closing = this.stop();
        if (callback) closing.then(() => callback(), callback);
        return closing;
    }

    updateSNI(host, identity) {
        if (!host || !identity) return false;
        const entry = { keys: [identity.key], certs: [identity.cert] };
        if (this.endpoint?.setSNIContexts) {
            this.endpoint.setSNIContexts({ [host]: entry });
        }
        const sni = { ...(this.options.sni || {}), [host]: entry };
        this.options = { ...this.options, sni };
        return true;
    }

    trackSession(session) {
        this.sessions.add(session);
        session.onerror = error => this.reportError(error);
        Promise.resolve(session.closed).then(
            () => this.sessions.delete(session),
            error => {
                this.sessions.delete(session);
                this.reportError(error);
            }
        );
        this.emit('connection', session);
    }

    dispatchStream(stream, headers) {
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
        this.listening = false;
        this.closed = true;
        this.sessions.clear();
        this.emit('close');
    }

    handleEndpointError(endpoint, error) {
        if (this.endpoint === endpoint) {
            this.endpoint = null;
            this.listening = false;
            this.closed = true;
            this.sessions.clear();
            this.emit('close');
        }
        this.reportError(error);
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
    const config = http3Config(server);
    if (!http3Enabled(server, config)) {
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

    const api = { enabled: true, available: true, reason: null, createServer };
    const instances = new Set();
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
        const listener = new QuicListener(nativeQuic, server, key, options);
        instances.add(listener);
        Object.defineProperty(api, key, { value: listener, enumerable: true, configurable: true });
        return listener;
    }

    async function refreshCertificate(host, identity) {
        const domain = String(host || '').toLowerCase().replace(/:\d+$/, '');
        if (!domain) return false;
        let updated = false;
        for (const listener of instances) updated = listener.updateSNI(domain, identity) || updated;
        return updated;
    }

    Object.defineProperties(api, {
        close: { value: shutdown },
        stop: { value: shutdown },
        refreshCertificate: { value: refreshCertificate }
    });
    (server.shutdownHandlers ??= new Set()).add(shutdown);
    return api;
}

export default { init };
