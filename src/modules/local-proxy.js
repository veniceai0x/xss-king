import http from 'node:http';
import net from 'node:net';

function isLoopback(host) {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

export async function startLocalProxy(upstreamUrl) {
  const upstream = new URL(upstreamUrl);
  const auth = 'Basic ' + Buffer.from(`${decodeURIComponent(upstream.username)}:${decodeURIComponent(upstream.password)}`).toString('base64');
  const upstreamPort = Number(upstream.port || 80);

  const server = http.createServer((req, res) => {
    const target = new URL(req.url);
    const headers = { ...req.headers, host: target.host };
    const options = isLoopback(target.hostname)
      ? { host: target.hostname, port: target.port || 80, method: req.method, path: target.pathname + target.search, headers }
      : { host: upstream.hostname, port: upstreamPort, method: req.method, path: req.url, headers: { ...headers, 'proxy-authorization': auth } };
    const proxyReq = http.request(options, (proxyRes) => {
      res.writeHead(proxyRes.statusCode, proxyRes.headers);
      proxyRes.pipe(res);
    });
    proxyReq.on('error', (e) => {
      res.statusCode = 502;
      res.end(String(e.message));
    });
    req.pipe(proxyReq);
  });

  server.on('connect', (req, clientSocket, head) => {
    const [host, portText] = req.url.split(':');
    const port = Number(portText || 443);
    if (isLoopback(host)) {
      const upstreamSocket = net.connect(port, host, () => {
        clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head.length) upstreamSocket.write(head);
        upstreamSocket.pipe(clientSocket);
        clientSocket.pipe(upstreamSocket);
      });
      upstreamSocket.on('error', () => clientSocket.destroy());
      return;
    }
    const upstreamReq = http.request({
      host: upstream.hostname,
      port: upstreamPort,
      method: 'CONNECT',
      path: `${host}:${port}`,
      headers: { host: req.url, 'proxy-authorization': auth },
    });
    upstreamReq.on('connect', (upstreamRes, upstreamSocket, upHead) => {
      clientSocket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (upHead.length) clientSocket.write(upHead);
      if (head.length) upstreamSocket.write(head);
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
    });
    upstreamReq.on('error', () => clientSocket.destroy());
    upstreamReq.end();
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { port: server.address().port, close: () => server.close() };
}
