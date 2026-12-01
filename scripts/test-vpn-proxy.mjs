import net from 'node:net';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

function parseArgs(argv) {
  let port = Number(process.env.PROXY_PORT || process.env.PORT || 10800);
  let host = process.env.PROXY_HOST || '127.0.0.1';
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--port' && argv[i + 1]) {
      port = Number(argv[++i]);
    } else if (arg.startsWith('--port=')) {
      port = Number(arg.slice('--port='.length));
    } else if (arg === '--host' && argv[i + 1]) {
      host = argv[++i];
    } else if (arg.startsWith('--host=')) {
      host = arg.slice('--host='.length);
    }
  }
  return { port, host, controlPort: port + 1 };
}

function formatIPv6(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(i).toString(16));
  }
  return groups.join(':');
}

function mapConnectErrorToRep(err) {
  switch (err?.code) {
    case 'ENETUNREACH':
      return 0x03; // Network unreachable
    case 'EHOSTUNREACH':
    case 'ENOTFOUND':
      return 0x04; // Host unreachable
    case 'ECONNREFUSED':
      return 0x05; // Connection refused
    case 'ETIMEDOUT':
      return 0x06; // TTL expired
    default:
      return 0x01; // General SOCKS server failure
  }
}

function buildReply(rep, bindAddress = '0.0.0.0', bindPort = 0) {
  const parts = bindAddress.split('.').map((n) => Number(n) & 0xff);
  const addrBytes = parts.length === 4 ? parts : [0, 0, 0, 0];
  const resp = Buffer.alloc(10);
  resp[0] = 0x05;
  resp[1] = rep;
  resp[2] = 0x00;
  resp[3] = 0x01; // IPv4 BND.ADDR
  resp[4] = addrBytes[0];
  resp[5] = addrBytes[1];
  resp[6] = addrBytes[2];
  resp[7] = addrBytes[3];
  resp.writeUInt16BE(bindPort & 0xffff, 8);
  return resp;
}

export function createVpnTestProxy({ port = 10800, host = '127.0.0.1' } = {}) {
  const controlPort = port + 1;
  let socksServer = null;
  let running = false;
  let connections = 0;
  const hosts = [];
  const activeSockets = new Set();

  function trackSocket(sock) {
    activeSockets.add(sock);
    sock.once('close', () => activeSockets.delete(sock));
  }

  function handleSocksClient(clientSocket) {
    trackSocket(clientSocket);
    let state = 'greeting'; // 'greeting' | 'request' | 'streaming'
    let buffer = Buffer.alloc(0);
    let remoteSocket = null;

    const cleanup = () => {
      if (remoteSocket && !remoteSocket.destroyed) remoteSocket.destroy();
      if (!clientSocket.destroyed) clientSocket.destroy();
    };

    clientSocket.on('error', cleanup);

    const onData = (chunk) => {
      if (state === 'streaming') return;
      buffer = Buffer.concat([buffer, chunk]);

      if (state === 'greeting') {
        if (buffer.length < 2) return;
        const ver = buffer[0];
        const nmethods = buffer[1];
        if (ver !== 0x05) {
          clientSocket.destroy();
          return;
        }
        if (buffer.length < 2 + nmethods) return;
        const methods = buffer.subarray(2, 2 + nmethods);
        buffer = buffer.subarray(2 + nmethods);

        if (methods.includes(0x00)) {
          clientSocket.write(Buffer.from([0x05, 0x00]));
          state = 'request';
        } else {
          clientSocket.write(Buffer.from([0x05, 0xff]));
          clientSocket.end();
          return;
        }
      }

      if (state === 'request') {
        if (buffer.length < 4) return;
        const ver = buffer[0];
        const cmd = buffer[1];
        const atyp = buffer[3];

        if (ver !== 0x05) {
          clientSocket.destroy();
          return;
        }

        let targetHost = '';
        let targetPort = 0;
        let atypName = '';
        let totalLen = 0;

        if (atyp === 0x01) {
          // IPv4
          totalLen = 4 + 4 + 2;
          if (buffer.length < totalLen) return;
          targetHost = `${buffer[4]}.${buffer[5]}.${buffer[6]}.${buffer[7]}`;
          targetPort = buffer.readUInt16BE(8);
          atypName = 'ipv4';
        } else if (atyp === 0x03) {
          // DOMAINNAME
          if (buffer.length < 5) return;
          const domainLen = buffer[4];
          totalLen = 4 + 1 + domainLen + 2;
          if (buffer.length < totalLen) return;
          targetHost = buffer.subarray(5, 5 + domainLen).toString('utf8');
          targetPort = buffer.readUInt16BE(5 + domainLen);
          atypName = 'domain';
        } else if (atyp === 0x04) {
          // IPv6
          totalLen = 4 + 16 + 2;
          if (buffer.length < totalLen) return;
          targetHost = formatIPv6(buffer.subarray(4, 20));
          targetPort = buffer.readUInt16BE(20);
          atypName = 'ipv6';
        } else {
          clientSocket.end(buildReply(0x08)); // Address type not supported
          return;
        }

        const leftover = buffer.subarray(totalLen);
        buffer = Buffer.alloc(0);

        if (cmd !== 0x01) {
          clientSocket.end(buildReply(0x07)); // Command not supported
          return;
        }

        state = 'streaming';
        clientSocket.removeListener('data', onData);

        connections += 1;
        hosts.push({
          host: targetHost,
          port: targetPort,
          atyp: atypName,
          timestamp: new Date().toISOString(),
        });

        remoteSocket = net.createConnection({ host: targetHost, port: targetPort });
        trackSocket(remoteSocket);

        let connected = false;

        remoteSocket.once('connect', () => {
          connected = true;
          const bndAddr = net.isIPv4(remoteSocket.localAddress || '')
            ? remoteSocket.localAddress
            : '0.0.0.0';
          const bndPort = remoteSocket.localPort || 0;
          clientSocket.write(buildReply(0x00, bndAddr, bndPort));

          if (leftover.length > 0) {
            remoteSocket.write(leftover);
          }
          clientSocket.pipe(remoteSocket);
          remoteSocket.pipe(clientSocket);
        });

        remoteSocket.on('error', (err) => {
          if (!connected && !clientSocket.destroyed) {
            clientSocket.end(buildReply(mapConnectErrorToRep(err)));
          }
          cleanup();
        });

        remoteSocket.on('close', () => {
          if (!clientSocket.destroyed) clientSocket.destroy();
        });
        clientSocket.on('close', () => {
          if (remoteSocket && !remoteSocket.destroyed) remoteSocket.destroy();
        });
      }
    };

    clientSocket.on('data', onData);
  }

  function startSocksListener() {
    return new Promise((resolve, reject) => {
      if (running && socksServer) {
        return resolve();
      }
      const srv = net.createServer(handleSocksClient);
      srv.once('error', (err) => {
        running = false;
        reject(err);
      });
      srv.listen(port, host, () => {
        socksServer = srv;
        running = true;
        resolve();
      });
    });
  }

  function stopSocksListenerAbruptly() {
    return new Promise((resolve) => {
      running = false;
      for (const sock of activeSockets) {
        try {
          sock.destroy();
        } catch {}
      }
      activeSockets.clear();

      if (!socksServer) {
        return resolve();
      }
      const srv = socksServer;
      socksServer = null;
      srv.close(() => resolve());
    });
  }

  function sendJson(res, status, data) {
    const body = Buffer.from(JSON.stringify(data), 'utf8');
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': body.length,
    });
    res.end(body);
  }

  const controlServer = http.createServer(async (req, res) => {
    const pathname = (req.url || '/').split('?')[0];
    const method = (req.method || 'GET').toUpperCase();

    if (method === 'GET' && pathname === '/stats') {
      return sendJson(res, 200, {
        running,
        port,
        controlPort,
        connections,
        hosts,
      });
    }

    if (method === 'POST' && pathname === '/reset') {
      connections = 0;
      hosts.length = 0;
      return sendJson(res, 200, { ok: true, running, connections, hosts });
    }

    if (method === 'POST' && pathname === '/shutdown') {
      await stopSocksListenerAbruptly();
      return sendJson(res, 200, { ok: true, running: false });
    }

    if (method === 'POST' && pathname === '/restart') {
      try {
        await startSocksListener();
        return sendJson(res, 200, { ok: true, running: true });
      } catch (err) {
        return sendJson(res, 500, { ok: false, error: err?.message || 'Restart failed' });
      }
    }

    return sendJson(res, 404, { error: 'Not Found' });
  });

  return {
    async start() {
      await startSocksListener();
      await new Promise((resolve, reject) => {
        controlServer.once('error', reject);
        controlServer.listen(controlPort, '127.0.0.1', resolve);
      });
    },
    async close() {
      await stopSocksListenerAbruptly();
      await new Promise((resolve) => controlServer.close(() => resolve()));
    },
  };
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  path.resolve(fileURLToPath(import.meta.url)).toLowerCase() ===
    path.resolve(process.argv[1]).toLowerCase();

if (isDirectRun) {
  const { port, host, controlPort } = parseArgs(process.argv.slice(2));
  const proxy = createVpnTestProxy({ port, host });
  await proxy.start();
  console.log(
    `SOCKS5 test VPN proxy listening on ${host}:${port}, control API on http://127.0.0.1:${controlPort}`
  );

  const shutdown = async () => {
    await proxy.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}
