import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createServer as createTcpServer } from 'node:net';
import test from 'node:test';
import QUIC from '../src/index.js';

const hasOpenSSL = spawnSync('openssl', ['version'], { stdio: 'ignore' }).status === 0;

test('creates an unstarted HTTP/3 server in a port registry', async () => {
    const context = { shutdownHandlers: new Set() };
    const quic = await QUIC.init(context);
    const listener = quic.createServer(443, { certificateFile: '/cert.pem', privateKeyFile: '/key.pem' });

    assert.equal(quic[443], listener);
    assert.equal(listener.listening, false);
    assert.equal(typeof listener.native.start, 'function');
    assert.equal(typeof listener.native.stop, 'function');
    assert.equal(listener.setOptions({ maxConnections: 64 }), listener);
    assert.equal(listener.handle({ stream: () => new Response('ok') }), listener);
    assert.equal(context.shutdownHandlers.size, 1);

    await listener.close();
    assert.equal(quic[443], listener);
    assert.equal(listener.listening, false);
});

test('rejects invalid ports and reuses duplicate port registrations', async () => {
    const quic = await QUIC.init({ shutdownHandlers: new Set() });
    assert.throws(() => quic.createServer(65536), RangeError);
    quic.createServer(443);
    assert.equal(quic.createServer(443), quic[443]);
});

test('binds QUIC and TCP concurrently on the same numeric port', { skip: !hasOpenSSL }, async () => {
    const directory = await mkdtemp(path.join(tmpdir(), 'cocreate-quic-test-'));
    const tcp = createTcpServer();
    try {
        const certificateFile = path.join(directory, 'cert.pem');
        const privateKeyFile = path.join(directory, 'key.pem');
        execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', privateKeyFile,
            '-out', certificateFile, '-subj', '/CN=localhost', '-days', '1'], { stdio: 'ignore' });

        const quic = await QUIC.init({ shutdownHandlers: new Set() });
        await new Promise((resolve, reject) => tcp.listen(0, '127.0.0.1', resolve).once('error', reject));
        const port = tcp.address().port;
        const listener = quic.createServer(port, { certificateFile, privateKeyFile });
        listener.handle({ stream: () => new Response('ok') });
        const ready = new Promise((resolve, reject) => {
            listener.once('listening', resolve);
            listener.once('error', reject);
        });
        listener.listen(port, '127.0.0.1');
        await ready;
        assert.equal(listener.listening, true);
        assert.equal(listener.port, port);
        await listener.close();
        assert.equal(listener.listening, false);
    } finally {
        if (tcp.listening) await new Promise(resolve => tcp.close(resolve));
        await rm(directory, { recursive: true, force: true });
    }
});
