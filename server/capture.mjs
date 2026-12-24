// 실시간 캡처 헬퍼: dumpcap(Wireshark에 포함)을 실행해 캡처 스트림을 WebSocket으로 브라우저에 전달한다.
// 브라우저는 네트워크 카드에 직접 접근할 수 없어서 이 로컬 프로세스가 대신 캡처한다.
// 화면에 보여 줄 문장은 브라우저 쪽 언어 사전에 있으므로 여기서는 오류 코드만 보낸다.
import { spawn, execFile } from 'node:child_process';
import { existsSync } from 'node:fs';
import os from 'node:os';
import { WebSocketServer } from 'ws';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const LOCAL_ADDRESSES = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const HIGH_WATER = 4 * 1024 * 1024;
/** dumpcap은 패킷을 모았다가 넘긴다(재 보니 길게는 0.3초 가까이). 멈추라고 하면 이만큼 기다려 남은 것까지 받는다 (ms) */
const LAST_PACKETS = 500;

function findDumpcap() {
  const candidates =
    process.platform === 'win32'
      ? ['C:\\Program Files\\Wireshark\\dumpcap.exe', 'C:\\Program Files (x86)\\Wireshark\\dumpcap.exe']
      : ['/usr/bin/dumpcap', '/usr/local/bin/dumpcap', '/opt/homebrew/bin/dumpcap', '/Applications/Wireshark.app/Contents/MacOS/dumpcap'];
  return [process.env.WIRESALMON_DUMPCAP, ...candidates].find((c) => c && existsSync(c)) ?? 'dumpcap';
}

function listInterfaces() {
  return new Promise((resolve, reject) => {
    execFile(findDumpcap(), ['-D'], { encoding: 'utf8', windowsHide: true }, (err, stdout, stderr) => {
      if (err && !stdout && !stderr) return reject(err);
      const local = os.networkInterfaces();
      const list = [];
      for (const line of `${stdout}\n${stderr}`.split(/\r?\n/)) {
        const m = /^(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$/.exec(line);
        if (!m) continue;
        const name = m[3] ?? m[2];
        const addrs = local[name] ?? local[m[2]] ?? [];
        const v4 = addrs.find((a) => a.family === 'IPv4' && !a.internal);
        list.push({ id: m[1], name, address: v4?.address ?? null });
      }
      list.sort((a, b) => Number(!!b.address) - Number(!!a.address));
      resolve(list);
    });
  });
}

// 개발 서버를 네트워크에 열어도(vite --host) 다른 컴퓨터에는 캡처를 내주지 않는다.
// Host와 Origin 헤더는 브라우저가 아니면 꾸밀 수 있으므로 실제 접속 주소를 본다.
const isThisComputer = (req) => LOCAL_ADDRESSES.has(req.socket.remoteAddress);

// 다른 웹사이트가 localhost의 캡처 소켓에 몰래 붙는 것을 막는다.
function isSameLocalOrigin(req) {
  const host = req.headers.host ?? '';
  const origin = req.headers.origin;
  if (!origin) return false;
  try {
    const o = new URL(origin);
    return o.host === host && LOCAL_HOSTS.has(o.hostname);
  } catch {
    return false;
  }
}

export function attachCapture(httpServer, middlewares) {
  if (!httpServer) return;

  middlewares.use('/api/interfaces', (req, res) => {
    if (!isThisComputer(req)) {
      res.statusCode = 403;
      res.end();
      return;
    }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    listInterfaces().then(
      (interfaces) => res.end(JSON.stringify({ interfaces })),
      () => {
        res.statusCode = 503;
        res.end(JSON.stringify({ error: 'dumpcap-missing' }));
      },
    );
  });

  const wss = new WebSocketServer({ noServer: true });

  httpServer.on('upgrade', (req, socket, head) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (url.pathname !== '/capture') return;
    const iface = url.searchParams.get('iface') ?? '';
    if (!isThisComputer(req) || !isSameLocalOrigin(req) || !/^\d+$/.test(iface)) {
      socket.destroy();
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => relay(ws, spawn(findDumpcap(), ['-i', iface, '-w', '-', '-q'], { windowsHide: true })));
  });
}

/** dumpcap의 출력을 브라우저에 전하고, 브라우저가 멈추라고 하거나 떠나면 dumpcap을 끝낸다 */
export function relay(ws, child) {
  let stderr = '';

  child.stdout.on('data', (chunk) => {
    if (ws.readyState !== ws.OPEN) return;
    ws.send(chunk, { binary: true });
    if (ws.bufferedAmount > HIGH_WATER) {
      child.stdout.pause();
      const timer = setInterval(() => {
        if (ws.bufferedAmount < HIGH_WATER / 2 || ws.readyState !== ws.OPEN) {
          clearInterval(timer);
          child.stdout.resume();
        }
      }, 50);
    }
  });
  child.stderr.on('data', (chunk) => {
    stderr = (stderr + chunk).slice(-2000);
  });
  child.on('error', () => {
    if (ws.readyState === ws.OPEN) {
      ws.send(JSON.stringify({ error: 'dumpcap-missing' }));
      ws.close();
    }
  });
  // exit는 stdout에 남은 데이터가 있어도 먼저 올 수 있어, 다 읽은 뒤에 오는 close를 기다린다
  child.on('close', (code) => {
    if (ws.readyState === ws.OPEN) {
      if (code) ws.send(JSON.stringify({ error: 'capture-stopped', detail: stderr.trim().split(/\r?\n/).pop() ?? '' }));
      ws.close();
    }
  });
  // 브라우저가 보내는 말은 멈추라는 것뿐이다
  ws.once('message', () => setTimeout(() => child.kill(), LAST_PACKETS));
  ws.on('close', () => child.kill());
  ws.on('error', () => child.kill());
}
