import { EventEmitter } from 'node:events';
import { HTTP3Server } from '@http3-server/server';

class QuicListener extends EventEmitter {
    constructor(port, options, reportError) {
        super();
        this.requestedPort = port;
        this.secure = true;
        this.options = { ...options };
        this.native = new HTTP3Server();
        this.handlers = {};
        this.applyHandlers();
        this.on('error', reportError);
        this.listening = false;
        this.starting = null;
        this.stopping = null;
    }

    get address() { return this.native.address; }
    get port() { return this.native.port ?? this.requestedPort; }
    get connections() { return this.native.connections; }
    getDiagnostics() { return this.native.getDiagnostics(); }

    setOptions(options = {}) {
        this.options = { ...this.options, ...options };
        return this;
    }

    handle(handlers = {}) {
        this.handlers = { ...this.handlers, ...handlers };
        this.applyHandlers();
        return this;
    }

    applyHandlers() {
        const handlers = this.handlers;
        this.native.handle({
            error: error => {
                this.emit('error', error);
                return handlers.error?.(error);
            },
            connection: (connection, metadata) => {
                this.emit('connection', connection, metadata);
                return handlers.connection?.(connection, metadata);
            },
            stream: (stream, headers, flags) => {
                this.emit('stream', stream, headers, flags);
                return handlers.stream?.(stream, headers, flags);
            }
        });
    }

    start(options = {}) {
        if (this.starting) return this.starting;
        const settings = { ...this.options, ...options };
        const { certificateFile, privateKeyFile, ...config } = settings;
        if (!certificateFile || !privateKeyFile) return Promise.reject(new Error(`QUIC port ${this.port} requires certificateFile and privateKeyFile.`));
        this.starting = this.native.start({ ...config, port: Number(config.port ?? this.requestedPort), address: config.address || process.env.BIND_IP || '0.0.0.0', certificateFile, privateKeyFile })
            .then(() => { this.listening = true; this.emit('listening'); return this; })
            .catch(error => { this.emit('error', error); throw error; })
            .finally(() => { this.starting = null; });
        return this.starting;
    }

    listen(port = this.requestedPort, address = this.options.address || process.env.BIND_IP || '0.0.0.0', callback) {
        this.start({ port: Number(port), address }).then(() => callback?.(), () => {});
        return this;
    }

    stop(options = { gracePeriodMs: 10000 }) {
        if (this.stopping) return this.stopping;
        this.stopping = Promise.resolve(this.starting).catch(() => {}).then(() => this.native.stop(options))
            .then(() => { this.listening = false; this.emit('close'); })
            .finally(() => { this.stopping = null; });
        return this.stopping;
    }

    close(callback) {
        const closing = this.stop();
        if (callback) closing.then(() => callback(), callback);
        return closing;
    }
}

/** Initialize the port-keyed HTTP/3 listener registry. */
async function init(server) {
    if (!server) throw new TypeError('QUIC.init requires a server instance.');
    const api = { createServer };
    const instances = new Set();
    const shutdown = async () => Promise.all([...instances].map(instance => instance.stop({ gracePeriodMs: 10000 })));

    function createServer(port, options = {}) {
        const key = Number(port);
        if (!Number.isInteger(key) || key < 0 || key > 65535) throw new RangeError(`Invalid QUIC port: ${port}`);
        if (api[key]) return api[key];
        const listener = new QuicListener(key, options, error => server.emit?.('quicError', error));
        instances.add(listener);
        Object.defineProperty(api, key, { value: listener, enumerable: true, configurable: true });
        return listener;
    }

    Object.defineProperties(api, { close: { value: shutdown }, stop: { value: shutdown } });
    (server.shutdownHandlers ??= new Set()).add(shutdown);
    return api;
}

export default { init };
