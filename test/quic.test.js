import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { once } from 'node:events';
import test from 'node:test';
import QUIC, { init } from '../src/index.js';

const hasOpenSSL = spawnSync('openssl', ['version'], { stdio: 'ignore' }).status === 0;

function makeServer(enabled = true) {
    const shutdownHandlers = new Set();
    const quic = { enabled };
    return {
        id: 'test-server',
        isWorker: true,
        state: { isProxy: false },
        shutdownHandlers,
        db: {
            async getOrganizationId() { return null; },
            async execute() { return { object: [{ serverId: 'test-server' }] }; }
        },
        evaluate: async ({ executeAST }) => executeAST,
        on() {},
        off() {},
        config: {
            get: key => key === 'quic' ? quic : undefined,
            query: async () => ({})
        }
    };
}

function makeNativeQuic() {
    const endpoints = [];
    const native = {
        endpoints,
        async listen(onSession, options) {
            let resolveClosed;
            let rejectClosed;
            const closed = new Promise((resolve, reject) => {
                resolveClosed = resolve;
                rejectClosed = reject;
            });
            const endpoint = {
                address: { address: '127.0.0.1', port: Number(options.endpoint.address.split(':').at(-1)) },
                listening: true,
                stats: { sessions: 0 },
                closed,
                onSession,
                options,
                async close() { this.listening = false; resolveClosed(); },
                destroy(error) { this.listening = false; error ? rejectClosed(error) : resolveClosed(); }
            };
            endpoints.push(endpoint);
            return endpoint;
        }
    };
    return native;
}

test('does not probe native QUIC when HTTP/3 is explicitly disabled', async () => {
    const server = makeServer(false);
    let loaded = false;
    const quic = await init(server, { loadNative: async () => { loaded = true; return makeNativeQuic(); } });
    assert.equal(loaded, false);
    assert.deepEqual(quic, { enabled: false, available: false, reason: 'disabled' });
    assert.equal(server.shutdownHandlers.size, 0);
});

test('treats a missing native QUIC API as an optional runtime capability', async () => {
    const quic = await init(makeServer(true), { loadNative: async () => ({}) });
    assert.equal(quic.enabled, true);
    assert.equal(quic.available, false);
    assert.equal(quic.reason, 'runtime-unavailable');
});

test('treats a missing QUIC activation flag as an optional runtime capability', async () => {
    const quic = await init(makeServer(true), {
        loadNative: async () => {
            throw Object.assign(new Error('QUIC is not activated.'), { code: 'ERR_QUIC_DISABLED' });
        }
    });
    assert.equal(quic.enabled, true);
    assert.equal(quic.available, false);
    assert.equal(quic.reason, 'runtime-unavailable');
});

test('loads the native capability dynamically on the current standard runtime', async () => {
    const quic = await init(makeServer(true));
    assert.equal(quic.enabled, true);
    assert.equal(typeof quic.available, 'boolean');
    if (!quic.available) assert.equal(quic.reason, 'runtime-unavailable');
});

test('creates an in-memory SNI listener and handles native HTTP/3 header callbacks', async () => {
    const server = makeServer(true);
    const native = makeNativeQuic();
    const quic = await init(server, { loadNative: async () => native });
    let received;
    const listener = quic.createServer(443, {
        sni: { 'example.test': { keys: ['key'], certs: [Buffer.from('certificate')] } }
    });
    listener.handle({ onheaders(headers) { received = { stream: this, headers }; } });
    await listener.start({ address: '127.0.0.1' });

    const endpoint = native.endpoints[0];
    assert.equal(endpoint.options.endpoint.address, '127.0.0.1:443');
    assert.equal(listener.listening, true);
    assert.equal(listener.address.port, 443);

    const stream = { destroy() {} };
    const headers = { ':method': 'GET', ':path': '/', ':authority': 'example.test' };
    await endpoint.options.onheaders.call(stream, headers);
    assert.deepEqual(received, { stream, headers });

    const key = generateKeyPairSync('ed25519').privateKey;
    assert.equal(await quic.refreshCertificate('example.test', { key, cert: Buffer.from('new certificate') }), true);
    assert.equal(endpoint.listening, false);
    assert.deepEqual(native.endpoints[1].options.sni['example.test'].keys, [key]);
    assert.equal(listener.listening, true);
    assert.equal(native.endpoints[1].options.enableEarlyData, false);

    await listener.stop({ gracePeriodMs: 100 });
    assert.equal(listener.listening, false);
    await quic.close();
});

test('rejects invalid ports and reuses duplicate port registrations', async () => {
    const quic = await init(makeServer(true), { loadNative: async () => makeNativeQuic() });
    assert.throws(() => quic.createServer(65536), RangeError);
    quic.createServer(443);
    assert.equal(quic.createServer(443), quic[443]);
});

test('native Node HTTP/3 serves requests when QUIC is compiled and activated', {
    skip: !hasOpenSSL,
    timeout: 20000
}, async t => {
    let nativeQuic;
    try { nativeQuic = await import('node:quic'); } catch { return t.skip('node:quic is unavailable'); }
    if (typeof nativeQuic.listen !== 'function') return t.skip('Node was not built with --experimental-quic or the runtime flag is absent');

    const directory = await mkdtemp(path.join(tmpdir(), 'cocreate-quic-native-'));
    const tcp = await import('node:net').then(({ createServer }) => createServer());
    try {
        const certificateFile = path.join(directory, 'cert.pem');
        const privateKeyFile = path.join(directory, 'key.pem');
        execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', privateKeyFile,
            '-out', certificateFile, '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-days', '1'], { stdio: 'ignore' });
        const { readFile } = await import('node:fs/promises');
        const [cert, key] = await Promise.all([readFile(certificateFile), readFile(privateKeyFile)]);
        const quic = await init(makeServer(true), { loadNative: async () => nativeQuic });
        const listener = quic.createServer(0, {
            alpn: 'h3',
            sni: { localhost: { keys: [createPrivateKey(key)], certs: [cert] } }
        });
        listener.handle({ onheaders(headers) {
            this.sendHeaders({ ':status': '200', 'content-type': 'text/plain' });
            this.writer.writeSync(Buffer.from(`served ${headers[':path']}`));
            this.writer.endSync();
        } });

        await new Promise((resolve, reject) => tcp.listen(0, '127.0.0.1', resolve).once('error', reject));
        const port = tcp.address().port;
        const started = once(listener, 'listening');
        await listener.start({ port, address: '127.0.0.1' });
        await started;
        assert.equal(listener.port, port);

        const session = await nativeQuic.connect(`127.0.0.1:${port}`, {
            servername: 'localhost',
            ca: cert,
            alpn: 'h3'
        });
        t.after(() => session.close());
        let responseHeaders;
        const stream = await session.createBidirectionalStream({
            onheaders(headers) { responseHeaders = headers; }
        });
        stream.sendHeaders({
            ':method': 'GET',
            ':path': '/health',
            ':scheme': 'https',
            ':authority': 'localhost'
        }, { terminal: true });
        const chunks = [];
        for await (const batch of stream) for (const chunk of batch) chunks.push(Buffer.from(chunk));
        assert.equal(responseHeaders[':status'], 200);
        assert.equal(Buffer.concat(chunks).toString(), 'served /health');

        const loop = await session.createBidirectionalStream();
        loop.onerror = () => {};
        loop.sendHeaders({ ':method': 'GET', ':path': '/loop', ':scheme': 'https',
            ':authority': `localhost:${port}`, 'x-cocreate-quic-route': 'test-server' }, { terminal: true });
        await assert.rejects(async () => {
            for await (const _batch of loop) { /* routing loop is rejected before dispatch */ }
        });
        await session.close();
        await listener.stop();
    } finally {
        if (tcp.listening) await new Promise(resolve => tcp.close(resolve));
        await rm(directory, { recursive: true, force: true });
    }
});

test('bounds stalled startup, destroys a late endpoint and ignores its state after restart', { timeout: 2000 }, async () => {
    const native = makeNativeQuic();
    const listen = native.listen.bind(native);
    const delayed = Promise.withResolvers();
    native.listen = () => delayed.promise;
    const quic = await init(makeServer(), { loadNative: async () => native });
    const listener = quic.createServer(443, { startTimeoutMs: 15 });
    listener.on('error', () => {});
    const starting = listener.start();
    const stopping = listener.stop();
    await assert.rejects(starting, /startup timed out/);
    await stopping;
    assert.equal(listener.listening, false);

    native.listen = listen;
    await listener.start();
    const current = listener.endpoint;
    const late = await listen(null, current.options);
    delayed.resolve(late);
    await late.closed;
    assert.equal(late.listening, false);
    assert.equal(listener.endpoint, current);
    await quic.close();
});

test('bounds forced shutdown, clears sessions and restarts after failure', { timeout: 2000 }, async () => {
    const native = makeNativeQuic();
    const quic = await init(makeServer(), { loadNative: async () => native });
    const listener = quic.createServer(443, { forceTimeoutMs: 15 });
    listener.on('error', () => {});
    await listener.start();
    const endpoint = listener.endpoint;
    const session = { closed: new Promise(() => {}) };
    endpoint.onSession(session);
    assert.equal(listener.connections, 1);
    const never = new Promise(() => {});
    endpoint.close = () => never;
    let forced = 0;
    endpoint.destroy = () => { forced++; return never; };
    const stopping = listener.stop({ gracePeriodMs: 15 });
    assert.equal(listener.listening, false);
    await assert.rejects(stopping, /forced shutdown timed out/);
    assert.equal(forced, 1);
    assert.equal(listener.connections, 0);
    assert.equal(listener.endpoint, null);

    await listener.start();
    const failure = new Error('endpoint failed');
    const error = new Promise(resolve => listener.once('error', resolve));
    listener.endpoint.onSession(session);
    listener.endpoint.destroy(failure);
    assert.equal(await error, failure);
    assert.equal(listener.connections, 0);
    assert.equal(listener.listening, false);
    await listener.start();
    await listener.stop();
});

test('renews all shared exact and wildcard contexts while preserving unrelated settings', async () => {
    const native = makeNativeQuic();
    const server = makeServer();
    const quic = await init(server, { loadNative: async () => native });
    const before = { certificateHost: 'cert.example.test', organizationId: 'org',
        keys: ['key'], certs: [Buffer.from('old certificate')], authoritative: false, port: 8443 };
    const unrelated = { port: 443, verifyPrivateKey: true };
    const listener = quic.createServer(443, {
        enableEarlyData: true, verifyClient: true, sni: {
            '*': before, 'api.example.test': before, 'other.test': unrelated
        }
    });
    await listener.start();
    assert.equal(await quic.refreshCertificate('unrelated.test', { key: 'key', cert: 'cert' }), false);
    const identity = { key: 'new key', cert: Buffer.from('new cert'), organizationId: 'org' };
    assert.equal(await quic.refreshCertificate('cert.example.test', identity), true);
    const { options } = listener.endpoint;
    assert.deepEqual(options.sni['*'], { ...before, keys: [identity.key], certs: [identity.cert] });
    assert.deepEqual(options.sni['api.example.test'], options.sni['*']);
    assert.deepEqual(options.sni['other.test'], unrelated);
    assert.equal(options.verifyClient, true);
    assert.equal(options.enableEarlyData, false);
    assert.equal(native.endpoints.length, 2);

    const listen = native.listen;
    listener.on('error', () => {});
    native.listen = async () => { throw new Error('unable to rebind'); };
    const latest = Buffer.from('latest cert');
    assert.equal(await quic.refreshCertificate('cert.example.test', { ...identity, cert: latest }), true);
    assert.equal(listener.listening, false);
    native.listen = listen;
    await listener.start();
    assert.equal(listener.endpoint.options.sni['*'].certs[0], latest);
    assert.equal(listener.endpoint.options.sni['api.example.test'].certs[0], latest);
    await listener.stop();
});
