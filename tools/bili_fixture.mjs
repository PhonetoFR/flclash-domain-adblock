// 本机 HTTP/2 模拟站和测试客户端。上游代理永远只连接本进程的回环端口。
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import http2 from 'node:http2';
import net from 'node:net';
import tls from 'node:tls';
import { once } from 'node:events';

const [proxy, upstream, home, options] = process.argv.slice(2);
const { decrypt, pass, hosts, ads, block, repetitions } = JSON.parse(options);
const local = '127.0.0.1';
const read = name => fs.readFileSync(`${home}/${name}`);
const original = read('origin.pem');
const ca = read('proxy.pem');
const intercepted = decrypt.length > 0;
const feed = { code: 0, data: { items: [
  { title: 'keep', card_goto: 'av', card_type: 'small_cover_v2' },
  { title: 'ad', card_goto: 'ad', ad_info: { id: 1 } },
] } };
const view = '/bilibili.app.viewunite.v1.View/';
const empty = Buffer.alloc(5);
const frame = bytes => Buffer.from([0, 0, 0, 0, bytes.length, ...bytes]);
const rec = [18, 3, 82, 69, 67];
const relate = frame([10, 3, 65, 68, 83, ...rec]);
const visits = [];
const server = http2.createSecureServer({
  key: read('origin.key'), cert: original, allowHTTP1: true,
}, (req, res) => {
  visits.push(req.url);
  req.resume();
  if (req.url.startsWith(view)) {
    res.writeHead(200, { 'content-type': 'application/grpc', 'grpc-status': '0' });
    res.end(req.url === view + 'AIRelateAsync' ? relate : frame(rec));
    return;
  }
  const body = req.url.startsWith('/x/v2/feed/index?') ? feed : { origin: true };
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
});
server.listen(0, local);
await once(server, 'listening');
const bridge = http.createServer();
let connections = 0;
bridge.on('connect', (req, client, head) => {
  connections++;
  client.setNoDelay(true);
  const socket = net.connect(server.address().port, local, () => {
    socket.setNoDelay(true);
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head.length) socket.write(head);
    socket.pipe(client).pipe(socket);
  });
  socket.on('error', () => client.destroy());
  client.on('error', () => socket.destroy());
});
bridge.listen(Number(upstream), local);
await once(bridge, 'listening');

async function request(host, path, authority = host) {
  const tunnel = http.request({
    host: local, port: Number(proxy), method: 'CONNECT', path: `${host}:443`, agent: false,
  });
  tunnel.end();
  const [response, socket] = await once(tunnel, 'connect');
  assert.equal(response.statusCode, 200);
  socket.setNoDelay(true);
  // 两条独立的信任链：只有明确列出的 B 站主机才信任临时内核 CA。
  const connection = tls.connect({
    socket, servername: host, ca: decrypt.includes(host) ? ca : original, ALPNProtocols: ['h2'],
  });
  await once(connection, 'secureConnect');
  assert.equal(connection.authorized, true);
  assert.equal(connection.alpnProtocol, 'h2');
  const client = http2.connect(`https://${host}`, { createConnection: () => connection });
  try {
    const grpc = path.startsWith(view);
    const stream = client.request({
      ':authority': authority, ':scheme': 'https', ':path': path, ':method': grpc ? 'POST' : 'GET',
      ...(grpc ? { 'content-type': 'application/grpc', te: 'trailers' } : {}),
    });
    let status;
    let grpcStatus;
    stream.on('response', h => { status = h[':status']; grpcStatus = h['grpc-status']; });
    stream.on('trailers', h => { grpcStatus = h['grpc-status']; });
    stream.end(grpc ? empty : undefined);
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    assert.equal(status, 200, `${host}${path}: ${Buffer.concat(chunks).toString().slice(0, 200)}`);
    if (grpc) assert.equal(grpcStatus, '0', path);
    const body = Buffer.concat(chunks);
    return grpc ? body : JSON.parse(body.toString());
  } finally {
    client.destroy();
  }
}

// 每次新建 CONNECT、TLS 和 HTTP/2 会话，轮换普通页面、信息流及二进制脚本请求。
async function measure(count) {
  const times = { passthrough: [], feed: [], grpc: [] };
  const timed = async (series, host, path, record) => {
    const start = process.hrtime.bigint();
    const result = await request(host, path);
    if (record) series.push(Number(process.hrtime.bigint() - start) / 1e6);
    return result;
  };
  for (let i = -15; i < count; i++) {
    const ok = await timed(times.passthrough, 'www.bilibili.com', '/health', i >= 0);
    assert.deepEqual(ok, { origin: true });
    const json = await timed(times.feed, 'app.bilibili.com', '/x/v2/feed/index?build=1', i >= 0);
    assert.deepEqual(json.data.items.map(item => item.title), ['keep']);
    const body = await timed(times.grpc, 'grpc.biliapi.net', view + 'AIRelateAsync', i >= 0);
    assert.deepEqual(body, frame(rec));
  }
  const results = {};
  for (const [name, samples] of Object.entries(times)) {
    const total = samples.reduce((x, y) => x + y, 0);
    samples.sort((a, b) => a - b);
    results[`${name}_p95_ms`] = +samples[Math.ceil(count * 0.95) - 1].toFixed(4);
    results[`${name}_rps`] = +(1000 * count / total).toFixed(2);
  }
  return results;
}

try {
  for (const host of [...hosts, ...pass]) {
    assert.deepEqual(await request(host, '/health'), { origin: true });
  }
  for (const ad of ads) {
    const beforeAd = connections;
    if (block) {
      await assert.rejects(request(ad, '/probe'), { code: 'ECONNRESET' });
      assert.equal(connections, beforeAd);
    } else {
      assert.deepEqual(await request(ad, '/probe'), { origin: true });
      assert.equal(connections, beforeAd + 1);
    }
  }
  assert.deepEqual(await request('www.bilibili.com', '/x/v2/splash/list?build=1'), { origin: true });
  const beforeSplash = visits.length;
  const splash = await request('app.bilibili.com', '/x/v2/splash/list?build=1');
  if (intercepted) assert.deepEqual(splash.data?.show, [], `splash: ${JSON.stringify(splash)}`);
  else assert.deepEqual(splash, { origin: true });
  assert.equal(visits.length - beforeSplash, intercepted ? 0 : 1);
  const items = (await request('app.bilibili.com', '/x/v2/feed/index?build=1')).data.items;
  assert.deepEqual(items.map(item => item.title), intercepted ? ['keep'] : ['keep', 'ad']);
  const beforePause = visits.length;
  const pause = await request('grpc.biliapi.net', view + 'PlayPause');
  assert.deepEqual(pause, intercepted ? empty : frame(rec));
  assert.equal(visits.length - beforePause, intercepted ? 0 : 1);
  const related = await request('grpc.biliapi.net', view + 'AIRelateAsync');
  assert.deepEqual(related, intercepted ? frame(rec) : relate);
  // 兼容性观察：部分 HTTP/2 客户端会在 :authority 中保留默认端口。
  const explicit = await request('app.bilibili.com', '/x/v2/splash/list?build=1', 'app.bilibili.com:443');
  const explicitFeed = await request('app.bilibili.com', '/x/v2/feed/index?build=1', 'app.bilibili.com:443');
  const explicitPause = await request('grpc.biliapi.net', view + 'PlayPause', 'grpc.biliapi.net:443');
  assert.deepEqual(explicitPause, intercepted ? empty : frame(rec));
  const explicitRelated = await request('grpc.biliapi.net', view + 'AIRelateAsync', 'grpc.biliapi.net:443');
  assert.deepEqual(explicitRelated, intercepted ? frame(rec) : relate);
  console.log(JSON.stringify({
    protocol: 'h2', verified_proxy_ca: decrypt,
    verified_origin_cert: [...hosts, ...pass].filter(h => !decrypt.includes(h)),
    ad_hosts: ads, ads_rejected_before_origin: block,
    splash_mock: intercepted, feed_titles: items.map(item => item.title),
    pause_empty_frame: pause.equals(empty), related_ad_removed: related.equals(frame(rec)),
    explicit_port_splash_mock: Array.isArray(explicit.data?.show),
    explicit_port_feed_titles: explicitFeed.data.items.map(item => item.title),
    explicit_port_pause_empty_frame: explicitPause.equals(empty),
    explicit_port_related_ad_removed: explicitRelated.equals(frame(rec)),
    origin_requests: visits.length,
    timings: repetitions ? await measure(repetitions) : undefined,
  }));
} finally {
  bridge.close();
  server.close();
}
