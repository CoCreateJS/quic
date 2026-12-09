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
    const http3 = { enabled };
    return {
        shutdownHandlers,
        config: { get: key => key === 'http3' ? http3 : key === 'http3.enabled' ? enabled : undefined }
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
                sniUpdates: [],
                setSNIContexts(entries) { this.sniUpdates.push(entries); },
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
    listener.updateSNI('example.test', { key, cert: Buffer.from('new certificate') });
    assert.deepEqual(endpoint.sniUpdates[0]['example.test'].keys, [key]);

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
            '-out', certificateFile, '-subj', '/CN=localhost', '-days', '1'], { stdio: 'ignore' });
        const { readFile } = await import('node:fs/promises');
        const [cert, key] = await Promise.all([readFile(certificateFile), readFile(privateKeyFile)]);
        const quic = await init(makeServer(true), { loadNative: async () => nativeQuic });
        const listener = quic.createServer(0, {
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
            rejectUnauthorized: false
        });
        t.after(() => session.close());
        const stream = await session.createBidirectionalStream({
            headers: {
                ':method': 'GET',
                ':path': '/health',
                ':scheme': 'https',
                ':authority': 'localhost'
            }
        });
        const chunks = [];
        for await (const batch of stream) for (const chunk of batch) chunks.push(Buffer.from(chunk));
        assert.equal(stream.headers[':status'], 200);
        assert.equal(Buffer.concat(chunks).toString(), 'served /health');
        await session.close();
        await listener.stop();
    } finally {
        if (tcp.listening) await new Promise(resolve => tcp.close(resolve));
        await rm(directory, { recursive: true, force: true });
    }
});
