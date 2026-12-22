// 캡처 헬퍼가 누구의 요청을 받는지 확인한다. 실제 네트워크와 dumpcap은 쓰지 않는다.
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { attachCapture } from '../server/capture.mjs';

const server = new EventEmitter();
let interfaces;
attachCapture(server, { use: (_path, handler) => (interfaces = handler) });

/** 캡처 소켓에 붙으려는 요청이 거절되는지 */
function refused(remoteAddress, host, origin) {
  let destroyed = false;
  // 허용되면 ws가 소켓에 쓰기 시작한다. Sec-WebSocket-Key가 없어서 연결이나 캡처까지 가지는 않는다.
  const socket = Object.assign(new EventEmitter(), { remoteAddress, destroy: () => (destroyed = true), write: () => true, end: () => {} });
  server.emit('upgrade', { url: '/capture?iface=1', method: 'GET', headers: { host, origin, upgrade: 'websocket' }, socket }, socket, Buffer.alloc(0));
  return destroyed;
}

const local = 'localhost:5173';
for (const address of ['127.0.0.1', '::1', '::ffff:127.0.0.1']) assert.equal(refused(address, local, `http://${local}`), false, address);
// 다른 컴퓨터가 헤더를 localhost로 꾸며도 거절한다
for (const address of ['192.168.0.20', '::ffff:192.168.0.20', 'fe80::1']) assert.equal(refused(address, local, `http://${local}`), true, address);
// 다른 웹사이트, DNS 재바인딩, Origin 없는 요청
assert.equal(refused('::1', local, 'https://evil.example'), true);
assert.equal(refused('::1', 'evil.example:5173', 'http://evil.example:5173'), true);
assert.equal(refused('::1', local), true);

// 인터페이스 목록도 이 컴퓨터에만 준다
const res = { statusCode: 200, body: undefined, setHeader() {}, end(body) { this.body = body; } };
interfaces({ socket: { remoteAddress: '192.168.0.20' } }, res);
assert.deepEqual([res.statusCode, res.body], [403, undefined]);

console.log('capture access checks passed');
