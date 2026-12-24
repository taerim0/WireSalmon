import assert from 'node:assert/strict';
import { endpointName, flowStatus, flowTitle } from '../src/core/describe.ts';
import { diagnose, problemOf } from '../src/core/diagnose.ts';
import { statusField } from '../src/core/httpline.ts';
import { CaptureError, CaptureReader } from '../src/core/reader.ts';
import { buildTroubleSample, buildWebVisitSample, COURSE, sampleNames, SAMPLE_LAYERS, SAMPLE_STEPS, SAMPLES } from '../src/core/sample.ts';
import { playback, realTime, shortName } from '../src/core/playback.ts';
import { explainRow, packetProblem } from '../src/core/row.ts';
import { decodeShare, encodeShare, flowCapture, ShareError } from '../src/core/share.ts';
import { Session } from '../src/core/session.ts';
import { bodyMissing, httpConversation, isText, pairExchanges, parseHttp, reassemble } from '../src/core/stream.ts';
import type { Flow } from '../src/core/types.ts';
import { timing } from '../src/core/timing.ts';
import { en } from '../src/i18n/en.ts';
import { ko } from '../src/i18n/ko.ts';
import { imageScale } from '../src/ui/exportFlow.ts';

function load(bytes: Uint8Array, chunkSize = bytes.length, L = ko): Session {
  const reader = new CaptureReader();
  const session = new Session(L);
  for (let o = 0; o < bytes.length; o += chunkSize) for (const raw of reader.push(bytes.subarray(o, o + chunkSize))) session.add(raw);
  return session;
}

function print(session: Session, L = ko) {
  for (const p of session.packets) console.log(String(p.no).padStart(3), p.proto.padEnd(6), p.fromA ? '→' : '←', p.summary);
  console.log();
  for (const f of session.flows) console.log(`[${f.app}] ${flowTitle(f, session.names, L)} — ${f.packets.length}`, flowStatus(f, L).map((c) => c.label).join(' / '));
  console.log();
}

const sample = buildWebVisitSample(en.sampleBodyLine);
const session = load(sample);
print(session);

assert.equal(session.packets.length, 42);
assert.ok(session.packets.every((p) => !p.truncated));
assert.deepEqual(
  session.flows.map((f) => f.app),
  ['DHCP', 'ARP', 'DNS', 'HTTP', 'DNS', 'HTTPS', 'PING'],
);
assert.equal(session.names.get('93.184.216.34'), 'example.com');

const http = session.flows[3];
assert.equal(http.host, 'example.com');
assert.deepEqual(http.tcp && [http.tcp.established, http.tcp.fin.a, http.tcp.fin.b, http.tcp.retransmits], [true, true, true, 0]);
assert.deepEqual(http.packets.slice(0, 3).map((p) => p.stage), ['open', 'open', 'open']);
assert.match(http.packets[2].summary, /^③/);
assert.match(http.packets[3].summary, /^GET \//);
assert.match(http.packets[5].summary, /^200 OK/);

const https = session.flows[5];
assert.equal(https.host, 'secure.example.com');
assert.match(https.packets[3].summary, /Client Hello.*secure\.example\.com/);

// 실시간 캡처처럼 잘게 쪼개 넣어도 결과가 같아야 한다
const streamed = load(sample, 7);
assert.deepEqual(
  streamed.packets.map((p) => p.summary),
  session.packets.map((p) => p.summary),
);

// pcapng (리틀 엔디언, 인터페이스 1개, 패킷 1개)
const frame = session.packets[4].data;
const pad = (4 - (frame.length % 4)) % 4;
const le32 = (n: number) => [n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255];
const epbLen = 32 + frame.length + pad;
const pcapng = new Uint8Array([
  ...[0x0a, 0x0d, 0x0d, 0x0a], ...le32(28), ...[0x4d, 0x3c, 0x2b, 0x1a], 1, 0, 0, 0, ...le32(0xffffffff), ...le32(0xffffffff), ...le32(28),
  ...le32(1), ...le32(20), 1, 0, 0, 0, ...le32(0), ...le32(20),
  ...le32(6), ...le32(epbLen), ...le32(0), ...le32(0x0006_0000), ...le32(0), ...le32(frame.length), ...le32(frame.length), ...frame, ...new Array(pad).fill(0), ...le32(epbLen),
]);
const ng = load(pcapng, 5);
assert.equal(ng.packets.length, 1);
assert.equal(ng.packets[0].proto, 'ARP');

// 영어: 같은 캡처가 영어 문장으로 풀리고, 구조(대화 묶음·단계)는 언어와 무관해야 한다
const english = load(sample, sample.length, en);
print(english, en);
assert.deepEqual(
  english.flows.map((f) => [f.app, f.packets.length]),
  session.flows.map((f) => [f.app, f.packets.length]),
);
assert.deepEqual(
  english.packets.map((p) => p.stage),
  session.packets.map((p) => p.stage),
);
assert.match(english.flows[3].packets[0].summary, /^① Connection request/);
assert.match(english.flows[3].packets[3].summary, /^GET \/ — fetch request/);
assert.equal(flowTitle(english.flows[2], english.names, en), 'Name lookup: example.com');

// 영어로 열었을 때 한국어 문장이 한 군데도 남아 있으면 안 된다
const hangul = /[가-힣]/;
for (const p of english.packets) {
  assert.ok(!hangul.test(p.summary), `${p.no}: ${p.summary}`);
  for (const layer of p.layers) {
    assert.ok(!hangul.test(layer.name + layer.brief + layer.osi + layer.role), `${p.no}: ${layer.name}`);
    assert.ok(layer.brief, `${p.no}: ${layer.name} has no brief`);
    for (const field of layer.fields) assert.ok(!hangul.test(field.label + field.value + (field.help ?? '')), `${p.no}: ${field.label}`);
  }
}
for (const f of english.flows) {
  assert.ok(!hangul.test(flowTitle(f, english.names, en) + (f.a.label ?? '') + (f.b.label ?? '')));
  assert.ok(!hangul.test(flowStatus(f, en).map((c) => c.label).join('')));
}

// 열어 둔 캡처의 언어를 바꾸면 처음부터 그 언어로 연 것과 같아야 한다
const switched = load(sample);
switched.relocalize(en);
assert.equal(switched.packets.length, 42);
assert.deepEqual(
  switched.packets.map((p) => p.summary),
  english.packets.map((p) => p.summary),
);
assert.deepEqual(
  switched.flows.map((f) => [f.id, f.a.label]),
  english.flows.map((f) => [f.id, f.a.label]),
);

// 진단: 잘 되는 샘플에서는 문제를 하나도 찾지 않아야 한다
for (const f of session.flows) assert.equal(problemOf(diagnose(f, session.names, ko, session.lastTs)), null, flowTitle(f, session.names, ko));
assert.equal(diagnose(http, session.names, ko, session.lastTs)[0].tone, 'ok');

// 시간 분해: 샘플을 만들 때 넣은 간격이 그대로 나와야 한다
const phase = (f: Session['flows'][number], kind: string) => Math.round(timing(f).phases.find((p) => p.kind === kind)?.ms ?? -1);
assert.equal(phase(session.flows[2], 'lookup'), 24);
assert.deepEqual([phase(http, 'dns'), phase(http, 'connect'), phase(http, 'wait')], [24, 18, 25]);
assert.deepEqual([phase(https, 'connect'), phase(https, 'tls')], [18, 22]);
assert.equal(phase(session.flows[6], 'rtt'), 23);
assert.equal(timing(session.flows[6]).phases[0].count, 2);

// 문제가 있는 샘플: 대화마다 기대한 진단이 나와야 한다
const trouble = load(buildTroubleSample(), undefined, en);
const verdicts = trouble.flows.map((f) => {
  const list = diagnose(f, trouble.names, en, trouble.lastTs);
  console.log(`[${f.app}] ${flowTitle(f, trouble.names, en)}`);
  for (const finding of list) console.log(`    ${finding.tone.padEnd(4)} ${finding.title}`);
  const t = timing(f);
  if (t.phases.length) console.log('    time', t.phases.map((p) => `${p.kind}=${en.timing.duration(p.ms)}${p.slow ? ' (slow)' : ''}`).join(', '));
  return [f.app, problemOf(list), list[0]?.title ?? ''] as const;
});
assert.deepEqual(
  verdicts.map(([app, problem]) => [app, problem]),
  [
    ['DNS', 'warn'], // 없는 이름
    ['TCP', 'bad'], // 연결 거부
    ['TCP', 'bad'], // 응답 없음
    ['PING', 'bad'],
    ['ARP', null], // 답이 안 보여도 다른 장비의 질문일 수 있어 문제로 단정하지 않는다
    ['DNS', 'bad'], // 답 없는 DNS 서버
    ['DNS', null],
    ['HTTP', 'warn'], // 연결은 됐지만 서버가 느림
    ['DNS', null],
    ['HTTP', 'bad'], // 500
    ['HTTP', 'warn'], // 404
    ['TCP', 'warn'], // 재전송 뒤 강제 종료
  ],
);
assert.match(verdicts[1][2], /refused \(port 8080\)/);
assert.match(verdicts[2][2], /No answer.*3 connection requests/);
assert.match(verdicts[7][2], /Slow: waiting for the server took 1\.85 s/);
assert.match(verdicts[9][2], /500/);
assert.match(verdicts[11][2], /cut the connection abruptly/);

const slow = timing(trouble.flows[7]);
assert.deepEqual(
  slow.phases.map((p) => [p.kind, Math.round(p.ms), p.slow, p.verySlow]),
  [
    ['dns', 180, true, false],
    ['connect', 18, false, false],
    ['wait', 1850, true, true],
  ],
);
assert.equal(slow.slowest?.kind, 'wait');

// 방금 보낸 요청은 아직 "응답 없음"이 아니다
const fresh = trouble.flows[2];
assert.equal(problemOf(diagnose({ ...fresh, packets: fresh.packets.slice(0, 1) }, trouble.names, en, fresh.firstTs + 0.2)), null);

// HTTP 메시지 이어 읽기: 헤더와 본문이 다른 패킷에 와도 하나의 응답으로 읽는다
const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const bytesOf = (s: string) => new TextEncoder().encode(s);
const talk = httpConversation(http);
assert.equal(talk.exchanges.length, 1);
assert.equal(talk.exchanges[0].request?.startLine, 'GET / HTTP/1.1');
const reply = talk.exchanges[0].response!;
assert.deepEqual([reply.status, reply.state, reply.declared, reply.body.length], [200, 'complete', 170, 170]);
assert.deepEqual([reply.headerPackets, reply.bodyPackets], [[14], [15]]);
assert.match(text(reply.body), /^<!doctype html>[\s\S]*<\/html>\n$/);
const notFound = httpConversation(trouble.flows[10]).exchanges[0];
assert.deepEqual([notFound.request?.path, notFound.response?.status, text(notFound.response!.body)], ['/old-page', 404, 'no such page\n']);
assert.equal(httpConversation(trouble.flows[1]).exchanges.length, 0);

// 순서가 바뀐 조각은 제자리에 넣고, 다시 온 조각은 버린다
const whole = bytesOf('HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789');
const piece = (from: number, to: number, no: number) => ({ offset: 1 + from, data: whole.subarray(from, to), no });
const shuffled = reassemble([piece(30, 49, 3), piece(0, 20, 1), piece(10, 30, 2), piece(0, 20, 4)], 1);
assert.equal(text(shuffled.data), text(whole));
assert.deepEqual([shuffled.stopped, shuffled.pieces.map((p) => p.no)], [undefined, [1, 2, 3]]);
const joined = parseHttp(shuffled, 'response')[0];
assert.deepEqual([joined.state, text(joined.body), joined.headerPackets, joined.bodyPackets], ['complete', '0123456789', [1, 2, 3], [3]]);
// 줄마다 그 줄을 실어 온 패킷을 안다
assert.deepEqual(joined.head, [
  { text: 'HTTP/1.1 200 OK', packets: [1] },
  { text: 'Content-Length: 10', packets: [1, 2, 3] },
  { text: '', packets: [3] },
]);

// 중간 조각이 없으면 그 앞까지만 잇고 불완전하다고 알린다
const holed = reassemble([piece(0, 42, 1), piece(46, 49, 3)], 1);
assert.equal(holed.stopped, 'gap');
const partial = parseHttp(holed, 'response')[0];
assert.deepEqual([partial.state, text(partial.body), partial.declared], ['cut', '012', 10]);

// 조각(chunked) 전송과 이어지는 두 번째 메시지
const chunkedStream = reassemble([{ offset: 0, no: 1, data: bytesOf('HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWire\r\n6\r\nSalmon\r\n0\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n') }], 0);
const [first, second] = parseHttp(chunkedStream, 'response');
assert.deepEqual([first.state, first.chunked, text(first.body)], ['complete', true, 'WireSalmon']);

// 조각 크기가 음수이거나 숫자가 아니면 거기서 멈춘다
for (const size of ['-6', '+3', '0x3', 'zz', '']) {
  const bad = parseHttp(reassemble([{ offset: 0, no: 1, data: bytesOf(`HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n${size}\r\n\r\n`) }], 0), 'response')[0];
  assert.deepEqual([bad.state, text(bad.body)], ['cut', 'ok'], size);
}

// 헤더 이름이 객체의 기본 속성과 같아도 설명은 글이어야 한다
for (const name of ['__proto__ :', 'constructor:']) {
  const capture = Buffer.from(buildWebVisitSample(ko.sampleBodyLine));
  const at = capture.indexOf('User-Agent:');
  assert.ok(at > 0);
  capture.write(name, at, 'latin1');
  const helps = load(capture).packets.flatMap((p) => p.layers.flatMap((l) => l.fields.map((field) => field.help)));
  assert.ok(helps.every((help) => typeof help === 'string'), name);
}
assert.deepEqual([second.status, second.body.length], [304, 0]);

// 길이를 알리지 않은 응답은 끝까지를 본문으로 본다
const open = parseHttp(reassemble([{ offset: 0, no: 1, data: bytesOf('HTTP/1.0 200 OK\r\n\r\nabc') }], 0), 'response')[0];
assert.deepEqual([open.state, text(open.body)], ['until-close', 'abc']);

// HEAD에 대한 응답은 길이를 알려도 본문이 없다: 다음 응답을 본문으로 삼키면 안 된다
const twoReplies = reassemble([{ offset: 0, no: 1, data: bytesOf('HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello') }], 0);
const afterHead = parseHttp(twoReplies, 'response', ['HEAD', 'GET']);
assert.deepEqual(afterHead.map((r) => text(r.body)), ['', 'hello']);

// 100 Continue 같은 중간 응답은 같은 요청에 붙고, 짝을 밀어내지 않는다
const withInterim = parseHttp(reassemble([{ offset: 0, no: 1, data: bytesOf('HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok') }], 0), 'response', ['POST', 'GET']);
const asked = parseHttp(reassemble([{ offset: 0, no: 1, data: bytesOf('POST /a HTTP/1.1\r\nContent-Length: 0\r\n\r\nGET /b HTTP/1.1\r\n\r\n') }], 0), 'request');
const paired = pairExchanges(asked, withInterim);
assert.deepEqual(
  paired.map((x) => [x.request?.path, x.interim.map((r) => r.status), x.response?.status]),
  [
    ['/a', [100], 201],
    ['/b', [], 200],
  ],
);

// 앞부분만 저장된 패킷: 원래 길이를 알고, 본문이 잘린 까닭을 정확히 말한다
const fullReply = session.packets[14];
const snapped = new Session(en);
for (const p of http.packets) snapped.add({ ts: p.ts, linkType: 1, data: p.no === 15 ? p.data.subarray(0, p.data.length - 100) : p.data, origLen: p.origLen });
const snappedReply = snapped.packets.find((p) => p.tcp && p.tcp.captured < p.tcp.payloadLen)!;
assert.deepEqual([snappedReply.tcp!.payloadLen, snappedReply.tcp!.captured], [fullReply.tcp!.payloadLen, fullReply.tcp!.payloadLen - 100]);
assert.equal(snapped.flows[0].tcp!.dataBytes, http.tcp!.dataBytes);
const snappedBody = httpConversation(snapped.flows[0]).exchanges[0].response!;
assert.deepEqual([snappedBody.state, snappedBody.cutBy, snappedBody.body.length], ['cut', 'short', 70]);

// 연결 요청이 b 쪽에서만 온 대화를 진단해도 죽지 않는다
const stray = { ...trouble.flows[2], packets: trouble.flows[2].packets.map((p) => ({ ...p, fromA: false })) } as Flow;
assert.equal(diagnose(stray, trouble.names, en, trouble.lastTs)[0].tone, 'bad');
assert.match(session.flows[3].packets[0].summary, /^①/);

// 강의 주제별 샘플: 각각 의도한 동작 하나를 보여 주는지 확인한다
const openSample = (id: string, L = en) => load(SAMPLES.find((s) => s.id === id)!.build(L.sampleBodyLine), undefined, L);
const lines = (f: Flow) => f.packets.map((p) => p.summary);
for (const sample of SAMPLES) {
  for (const L of [ko, en]) assert.ok(L.samples[sample.id]?.description, `${sample.id} has no description`);
  const s = openSample(sample.id);
  assert.ok(s.packets.every((p) => !p.truncated && p.layers.every((l) => l.brief)), sample.id);
  for (const p of s.packets) assert.ok(!hangul.test(p.summary + p.layers.map((l) => l.fields.map((f) => f.label + f.value + (f.help ?? '')).join('')).join('')), `${sample.id} #${p.no}: ${p.summary}`);
  // 장애 진단 샘플은 모든 대화에, 나머지는 어느 대화에도 문제 표시가 없어야 한다
  if (sample.id === 'trouble') continue;
  const isTrouble = COURSE.some((c) => c.id === sample.id && c.step === 'trouble');
  for (const f of s.flows) assert.equal(problemOf(diagnose(f, s.names, en, s.lastTs)) !== null, isTrouble, `${sample.id}: ${flowTitle(f, s.names, en)}`);
}

// 학습 샘플의 질문: 답과 오답 풀이가 실제 패킷을 가리키고, 두 언어가 같은 패킷을 말한다
for (const { id, answer, build } of COURSE) {
  for (const L of [ko, en]) {
    const s = new Session(L, (L) => sampleNames(L.quiz.names));
    for (const raw of new CaptureReader().push(build(L.sampleBodyLine))) s.add(raw);
    const { wrong, ...texts } = L.questions[id];
    assert.ok(Object.values(texts).every(Boolean), id);
    const explained = wrong.flatMap(([packets]) => packets);
    assert.equal(new Set(explained).size, explained.length, `${id}: a packet has two reasons`);
    assert.ok(!explained.includes(answer), `${id}: the answer is also explained as wrong`);
    for (const no of [answer, ...explained]) assert.ok(s.packets[no - 1], `${id} #${no}`);
    // 학습 샘플에는 이름 없이 IP 주소로만 나오는 상대가 없고, 언어를 바꿔도 이름이 남는다
    for (const f of s.flows) for (const end of [f.a, f.b]) assert.notEqual(endpointName(end, s.names), end.addr, id);
    s.relocalize(en);
    if (s.flows[0].a.addr) assert.equal(endpointName(s.flows[0].a, s.names), en.quiz.names.me, id);
  }
  assert.deepEqual(ko.questions[id].wrong.map(([packets]) => packets), en.questions[id].wrong.map(([packets]) => packets), id);
}
assert.deepEqual(Object.keys(ko.questions), COURSE.map((c) => c.id));
{
  // 샘플을 고치면 답도 함께 봐야 하는 것들
  const answerOf = (id: string) => {
    const s = openSample(id);
    const at = COURSE.find((c) => c.id === id)!.answer - 1;
    return { packets: s.packets, packet: s.packets[at], wait: s.packets[at].ts - s.packets[at - 1].ts };
  };
  for (const id of ['tcp-timeout', 'http-slow']) {
    const { packets, wait } = answerOf(id);
    assert.equal(wait, Math.max(...packets.slice(1).map((p, i) => p.ts - packets[i].ts)), id);
  }
  const { packets, wait } = answerOf('ping');
  assert.deepEqual([1, 3, 5].map((i) => (packets[i].ts - packets[i - 1].ts).toFixed(3)), ['0.023', '0.025', '0.022']);
  assert.equal(wait.toFixed(3), '0.025');
  assert.match(answerOf('tls-start').packet.summary, /secure\.example\.com/);
  assert.match(answerOf('http-errors').packet.summary, /^500/);
  assert.match(answerOf('http-conditional').packet.summary, /^304/);
}

// 모든 항목에 두 언어로 설명이 있고, 웹 요청의 설명은 그 패킷의 실제 주소를 말한다
for (const L of [ko, en]) {
  for (const sample of SAMPLES) {
    for (const p of openSample(sample.id, L).packets) {
      for (const field of p.layers.flatMap((l) => l.fields)) assert.ok(field.help && !/undefined|NaN/.test(field.help), `${L.tag} ${sample.id} #${p.no}: ${field.label}`);
    }
  }
  // 항목에 표시한 바이트 위치에 실제로 그 값이 있다
  for (const sample of SAMPLES) {
    for (const p of openSample(sample.id, L).packets) {
      for (const layer of p.layers) {
        for (const field of layer.fields) {
          const where = `${L.tag} ${sample.id} #${p.no}: ${field.label}`;
          if (!field.at) {
            assert.ok(layer.id === 'tcp' && [L.tcp.relative, L.tcp.payload].includes(field.label), where);
            continue;
          }
          const bytes = p.data.subarray(...field.at);
          assert.ok(bytes.length > 0 && bytes.length === field.at[1] - field.at[0], where);
          const text = new TextDecoder().decode(bytes);
          const number = bytes.reduce((n, b) => n * 256 + b, 0);
          const dotted = Array.from(bytes.slice(-4)).join('.');
          const mac = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join(':');
          if (layer.id === 'http' && field.label !== L.http.body && field.label !== L.http.method && field.label !== L.http.path && field.label !== L.http.statusLabel) assert.equal(text, `${field.label}: ${field.value}`, where);
          else if (layer.id === 'http') assert.ok(field.value.startsWith(text.slice(0, 300)), where);
          else if (/^\d+\.\d+\.\d+\.\d+$/.test(field.value)) assert.equal(dotted, field.value, where);
          else if (/^([\da-f]{2}:){5}[\da-f]{2}$/.test(field.value)) assert.equal(mac, field.value, where);
          else if (/^\d+$/.test(field.value)) assert.equal(number, Number(field.value), where);
          else if (field.label === L.tls.sni) assert.equal(text, field.value, where);
        }
      }
    }
  }
  const request = openSample('http-slow', L).packets.flatMap((p) => p.layers).find((l) => l.id === 'http')!;
  assert.match(request.fields[0].help!, /http:\/\/slow\.example\.com\/report/);
}

// 목록: 26개가 배우는 순서대로 묶여 있고, 제목과 짧은 말이 두 언어에 모두 있다
assert.equal(new Set(SAMPLES.map((s) => s.id)).size, SAMPLES.length);
assert.equal(COURSE.length, 26);
assert.deepEqual([...new Set(COURSE.map((s) => s.step))], SAMPLE_STEPS);
assert.deepEqual(new Set(COURSE.map((s) => s.layer)), new Set(SAMPLE_LAYERS));
for (const { id } of COURSE) for (const L of [ko, en]) assert.ok(L.samples[id].title && L.samples[id].line, id);

// 주제가 하나뿐인 샘플: 그 장면만 들어 있다
const only = (id: string) => {
  const { flows } = openSample(id);
  assert.equal(flows.length, 1, id);
  return flows[0];
};
const tcpFlags = (f: Flow) => f.packets.map((p) => p.tcp!.flags);
assert.deepEqual(only('dns-lookup').packets.map((p) => p.info?.dns?.response), [false, true]);
assert.deepEqual(tcpFlags(only('tcp-open')), [0x02, 0x12, 0x10]);
assert.deepEqual(only('tcp-close').packets.filter((p) => p.tcp!.flags & 1).map((p) => p.fromA), [true, false]);
const counting = only('tcp-seq-ack');
const base = counting.packets[0].tcp!.seq;
assert.deepEqual(counting.packets.filter((p) => !p.fromA && p.tcp!.flags === 0x10).map((p) => p.tcp!.ack - base), [101, 301, 601]);
assert.deepEqual([only('tcp-timeout').tcp!.retransmits, only('tcp-fast-retransmit').tcp!.retransmits], [2, 1]);
assert.deepEqual(httpConversation(only('http-request')).exchanges.map((x) => [x.request?.startLine, x.response?.status]), [['GET / HTTP/1.1', 200]]);
assert.deepEqual(only('ping').packets.map((p) => p.info?.icmp?.echo), ['request', 'reply', 'request', 'reply', 'request', 'reply']);
assert.ok(only('dns-silent').packets.every((p) => p.fromA) && only('tcp-no-answer').packets.every((p) => p.fromA));
assert.deepEqual(tcpFlags(only('tcp-refused')), [0x02, 0x14]);
assert.equal(tcpFlags(only('tcp-reset')).at(-1), 0x14);
assert.equal(timing(only('http-slow')).slowest?.kind, 'wait');
assert.deepEqual(openSample('http-errors').flows.map((f) => httpConversation(f).exchanges[0].response?.status), [404, 500]);
{
  const [a, b] = httpConversation(only('http-cookie')).exchanges;
  const find = (m: { headers: [string, string][] } | undefined, name: string) => m?.headers.find(([k]) => k === name)?.[1];
  assert.equal(find(b.request, 'Cookie'), find(a.response, 'Set-Cookie')?.split(';')[0]);
  const [first, again] = httpConversation(only('http-conditional')).exchanges;
  assert.equal(find(again.request, 'If-Modified-Since'), find(first.response, 'Last-Modified'));
  assert.deepEqual([again.response?.status, again.response?.body.length], [304, 0]);
}

// HTTP/1.0은 객체마다 연결 하나, HTTP/1.1은 연결 하나에 요청 둘
const connections = openSample('http-connections');
assert.deepEqual(connections.flows.map((f) => [f.host, httpConversation(f).exchanges.length]), [['http10.example.com', 1], ['http10.example.com', 1], ['http11.example.com', 2]]);

// 쿠키와 조건부 GET: 두 번째 요청이 쿠키와 날짜를 돌려보내고 본문 없는 304를 받는다
const [firstVisit, secondVisit] = httpConversation(openSample('http-cookie-cache').flows[0]).exchanges;
const header = (msg: { headers: [string, string][] } | undefined, name: string) => msg?.headers.find(([k]) => k === name)?.[1];
assert.equal(header(secondVisit.request, 'Cookie'), header(firstVisit.response, 'Set-Cookie')?.split(';')[0]);
assert.equal(header(secondVisit.request, 'If-Modified-Since'), header(firstVisit.response, 'Last-Modified'));
assert.deepEqual([secondVisit.response?.status, secondVisit.response?.body.length], [304, 0]);

assert.deepEqual(
  openSample('dns-records').flows.map((f) => f.packets[1].summary),
  [
    '"example.com is at 93.184.216.34"',
    '"www.example.com is at 93.184.216.34"',
    '"ipv6.example.com is at 2606:2800:220:1:248:1893:25c8:1946"',
    '"example.net" mail server: 10 mail.example.net',
    '"example.org" name server: ns1.example.org (and 1 more)',
  ],
);

assert.deepEqual(openSample('udp-vs-tcp').flows.map((f) => [f.app, f.packets.length]), [['UDP', 2], ['TCP', 10]]);

// 4단계로 끊기: FIN, ACK, (서버가 마저 보냄), FIN, ACK
const closing = openSample('tcp-open-close').flows[0];
assert.deepEqual(closing.packets.slice(7).map((p) => [p.fromA, p.tcp!.flags & 1, p.tcp!.payloadLen]), [[true, 1, 0], [false, 0, 0], [false, 0, 4], [true, 0, 0], [false, 1, 0], [true, 0, 0]]);
assert.deepEqual([closing.tcp!.fin.a, closing.tcp!.fin.b], [true, true]);

const [timeout, fast] = openSample('tcp-retransmit').flows;
assert.deepEqual(lines(timeout).slice(3, 6).map((s) => s.startsWith('[Resent]')), [false, true, true]);
assert.deepEqual(timeout.packets.slice(3, 6).map((p) => Math.round((p.ts - timeout.packets[3].ts) * 1000)), [0, 1000, 3000]);
assert.deepEqual(lines(fast).slice(9, 13).map((s) => s.slice(0, 16)), ['Duplicate ACK #1', 'Duplicate ACK #2', 'Duplicate ACK #3', '[Fast retransmit']);
assert.deepEqual([timeout.tcp!.retransmits, fast.tcp!.retransmits, fast.tcp!.dupAcks.b], [2, 1, 0]);

const flowControl = openSample('tcp-flow-control').flows[0];
assert.deepEqual(flowControl.packets.filter((p) => !p.fromA && p.tcp!.payloadLen === 0 && !(p.tcp!.flags & 3)).map((p) => p.tcp!.window), [2000, 1000, 0, 0, 0, 3000, 2000]);
assert.deepEqual(lines(flowControl).slice(8, 14).map((s) => s.split(' (')[0].split(' —')[0]), ['No room to receive', 'Window probe', 'No room to receive', 'Window probe', 'No room to receive', 'Room again']);
assert.deepEqual([flowControl.tcp!.zeroWindows, flowControl.tcp!.retransmits, flowControl.tcp!.dataBytes], [1, 0, 4000]);

assert.deepEqual(openSample('dhcp').flows[0].packets.map((p) => p.info?.dhcp), [1, 2, 3, 5]);

// 쪼개진 조각은 첫 조각과 같은 대화에 들어간다
const fragmented = openSample('ip-fragment');
assert.deepEqual([fragmented.flows.length, fragmented.flows[0].packets.length], [1, 8]);
assert.deepEqual(fragmented.packets.slice(2, 5).map((p) => [p.fromA, p.layers[1].fields[5].value]), [
  [true, 'fragment (offset 0, more to come)'],
  [true, 'fragment (offset 1480, more to come)'],
  [true, 'fragment (offset 2960, last piece)'],
]);

// 라우터의 알림은 원래 핑 대화에 들어가고, 알림을 받은 요청은 "응답 없음"이 아니다
const trace = openSample('traceroute');
assert.equal(trace.flows.length, 1);
assert.deepEqual(trace.packets.filter((p) => !p.fromA).map((p) => p.src), ['192.168.0.1', '10.45.0.1', '203.0.113.254', '93.184.216.34']);
assert.match(trace.packets[0].summary, /^\[TTL 1\] Ping request/);
assert.deepEqual(diagnose(trace.flows[0], trace.names, en, trace.lastTs).map((d) => d.tone), ['info']);

assert.deepEqual(openSample('arp').flows.map((f) => [f.app, f.packets.length]), [['ARP', 2], ['PING', 2]]);

// 공유 링크: 대화 하나를 담아 보내고 받는다
const shareRoundTrip = async (s: Session, f: Flow, headersOnly: boolean) => {
  const value = await encodeShare(flowCapture(f.packets, s.rawsOf(f), headersOnly), headersOnly);
  assert.match(value, /^[hf]\.[\w-]+$/);
  const decoded = await decodeShare(value);
  assert.equal(decoded.headersOnly, headersOnly);
  return { value, bytes: decoded.capture, received: load(decoded.capture) };
};
const asText = (bytes: Uint8Array) => Buffer.from(bytes).toString('latin1');
for (const sample of SAMPLES) {
  const s = load(sample.build(ko.sampleBodyLine));
  for (const f of s.flows) {
    // 내용 포함: 받은 쪽에서 설명까지 똑같이 읽힌다
    const full = await shareRoundTrip(s, f, false);
    assert.equal(full.received.flows.length, 1, `${sample.id}: ${f.key}`);
    assert.deepEqual(full.received.packets.map((p) => p.summary), f.packets.map((p) => p.summary), `${sample.id}: ${f.key}`);
    assert.deepEqual(full.received.packets.map((p) => Math.round((p.ts - full.received.t0) * 1e6)), f.packets.map((p) => Math.round((p.ts - f.firstTs) * 1e6)));
    assert.deepEqual(full.received.packets.map((p) => p.origLen), f.packets.map((p) => p.origLen));

    // 내용 빼고: 패킷 수와 TCP 번호·신호·길이는 같고, 응용 계층 내용은 남지 않는다
    const cut = await shareRoundTrip(s, f, true);
    assert.equal(cut.received.packets.length, f.packets.length);
    assert.ok(cut.value.length <= full.value.length + 8, `${sample.id}: ${f.key}`);
    assert.deepEqual(
      cut.received.packets.map((p) => p.tcp && [p.tcp.seq, p.tcp.ack, p.tcp.flags, p.tcp.payloadLen, p.tcp.captured]),
      f.packets.map((p) => p.tcp && [p.tcp.seq, p.tcp.ack, p.tcp.flags, p.tcp.payloadLen, 0]),
    );
    assert.ok(cut.received.packets.every((p) => !p.truncated), `${sample.id}: ${f.key}`);
    const carried = asText(cut.bytes);
    for (const secret of ['example.', 'session=', 'GET ', 'HTTP/1', 'my-pc']) assert.ok(!carried.includes(secret), `${sample.id}: ${f.key} still carries ${secret}`);
    if (f.tcp) assert.deepEqual(cut.received.packets.map((p) => p.stage), f.packets.map((p) => p.stage), `${sample.id}: ${f.key}`);
  }
}

// 내용을 뺀 대화도 흐름과 재전송은 그대로 읽히고, 종류는 포트로 짐작한다
const webFlow = session.flows[3];
const webCut = (await shareRoundTrip(session, webFlow, true)).received;
assert.deepEqual([webCut.flows[0].app, webCut.flows[0].host, httpConversation(webCut.flows[0]).exchanges.length], ['HTTP', undefined, 0]);
assert.match(webCut.packets[3].summary, /HTTP/);
assert.equal(webCut.flows[0].tcp!.dataBytes, webFlow.tcp!.dataBytes);
const resent = load(SAMPLES.find((s) => s.id === 'tcp-retransmit')!.build(''));
const resentCut = (await shareRoundTrip(resent, resent.flows[1], true)).received;
assert.equal(resentCut.flows[0].tcp!.retransmits, 1);
const traced = load(SAMPLES.find((s) => s.id === 'traceroute')!.build(''));
assert.equal((await shareRoundTrip(traced, traced.flows[0], true)).received.flows.length, 1);

// 손상되거나 조작된 링크는 오류로 끝나야 한다
for (const bad of ['', 'x', 'x.AAAA', 'f', 'f.', 'h.@@@@', 'h.AAAAAAAA', `h.${'A'.repeat(70000)}`]) await assert.rejects(decodeShare(bad), ShareError, bad);
await assert.rejects(decodeShare(await encodeShare(new Uint8Array(5 * 1024 * 1024), true)), ShareError, 'zip bomb');
const linkValue = await encodeShare(sample, true);
await assert.rejects(decodeShare(linkValue.slice(0, Math.floor(linkValue.length / 2))), ShareError, 'cut link');

// 재생: 어떤 대화든 시각이 말이 되어야 하고, 재생 위치로 모든 패킷을 찾아갈 수 있어야 한다
function checkPlayback(f: Flow) {
  const play = playback(f);
  assert.equal(play.trips.length, f.packets.length);
  assert.ok(play.oneWay > 0 && play.length > 0 && Number.isFinite(play.length));
  let before = 0;
  for (const part of play.parts) {
    assert.ok(part.at === before && part.length > 0 && part.real > 0);
    before = part.at + part.length;
  }
  for (const trip of play.trips) {
    assert.ok(trip.arrive > trip.depart);
    const { t, idle } = realTime(play, trip.shown);
    const next = play.trips[play.trips.indexOf(trip) + 1];
    assert.ok(trip.shown >= 0 && trip.shown <= play.length && idle === 0 && (!next || next.leaves >= trip.shown - 1e-6), `${f.app} ${trip.packet.no}`);
    assert.ok(t > trip.depart - 1e-6 && t < trip.arrive, `${f.app} ${trip.packet.no}: ${trip.depart} ${t} ${trip.arrive}`);
    assert.ok(shortName(trip.packet, en));
  }
  return play;
}
for (const { build } of SAMPLES) for (const f of load(build('x')).flows) checkPlayback(f);
const quick = load(SAMPLES.find((s) => s.id === 'tcp-fast-retransmit')!.build('')).flows[0];
const fastPlay = checkPlayback(quick);
assert.equal(fastPlay.near, 'a');
assert.equal(Math.round(fastPlay.rtt!), 18);
assert.deepEqual(fastPlay.trips.filter((t) => t.fate === 'lost').map((t) => t.packet.no), [5]);
// 서버 쪽에서 잡은 캡처라면 확인이 빨리 나가는 쪽이 서버이다
const atServer = { ...quick, packets: quick.packets.map((p) => ({ ...p, ts: p.fromA ? p.ts + 0.009 : p.ts - 0.0085 })).sort((x, y) => x.ts - y.ts) };
assert.equal(playback(atServer).near, 'b');
// 답이 한 번도 없으면 도착했는지 알 수 없고, 다시 보낸 것보다 앞선 요청은 사라진 것으로 본다
const silent = trouble.flows.find((f) => f.tcp && f.packets.length > 1 && f.packets.every((p) => p.fromA))!;
const silentPlay = checkPlayback(silent);
assert.equal(silentPlay.rtt, null);
assert.deepEqual(silentPlay.trips.map((t) => t.fate), silent.packets.map((_, i) => (i < silent.packets.length - 1 ? 'lost' : 'unknown')));
// 2초 쉬는 구간은 줄여서 재생하되, 실제 길이를 알려 준다
const cookie = checkPlayback(load(SAMPLES.find((s) => s.id === 'http-cookie')!.build('')).flows[0]);
const rest = cookie.parts.find((p) => p.idle)!;
assert.ok(cookie.length < 250 && rest.real > 1900 && realTime(cookie, rest.at + 1).idle === rest.real);

// 아무렇게나 망가진 캡처를 해석해도 해석기, 진단, 시간 분해, 메시지 잇기가 죽으면 안 된다
let seed = 12345;
const random = (n: number) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
for (const entry of SAMPLES) {
  const original = entry.build('x');
  for (let round = 0; round < 40; round++) {
    const broken = original.slice();
    for (let i = 0; i < 30; i++) broken[24 + random(broken.length - 24)] = random(256);
    const s = new Session(en);
    try {
      for (const raw of new CaptureReader().push(broken)) s.add(raw);
    } catch (e) {
      assert.equal((e as Error).name, 'Error', String(e));
    }
    for (const f of s.flows) {
      diagnose(f, s.names, en, s.lastTs);
      timing(f);
      flowTitle(f, s.names, en);
      flowStatus(f, en);
      httpConversation(f);
      checkPlayback(f);
    }
    for (const p of s.packets) explainRow(p, s.packets[p.no - 2], s.flows[p.flowId! - 1], s.names, s.t0, en);
  }
}

// 표에서 고른 줄은 칸마다 그 패킷의 값으로 설명한다
const cellsOf = (s: Session, no: number, L = en) => explainRow(s.packets[no - 1], s.packets[no - 2], s.flows[s.packets[no - 1].flowId! - 1], s.names, s.t0, L);
const getCells = cellsOf(english, 12);
assert.deepEqual(getCells.map((c) => c.value), ['0.651 s', '192.168.0.10', 'example.com (93.184.216.34)', 'HTTP', '165 bytes', '12']);
assert.match(getCells[0].help!, /0\.651 s after the first.* 0\.002 s after/);
assert.match(getCells[2].help!, /named example\.com.* Port 80 is used for HTTP/);
assert.match(getCells[4].help!, /54 bytes.*111 bytes/);
assert.match(cellsOf(english, 1)[1].help!, /not been given an address/);
assert.match(cellsOf(english, 1)[2].help!, /everyone/);
assert.match(cellsOf(trace, 2)[1].help!, /router/);
for (const { id } of SAMPLES) {
  for (const L of [ko, en]) {
    const s = load(SAMPLES.find((x) => x.id === id)!.build('x'), undefined, L);
    for (const p of s.packets) for (const c of cellsOf(s, p.no, L)) assert.ok(c.value && c.help && !/undefined|NaN/.test(c.value + c.help), `${id} ${p.no} ${c.label}`);
  }
}
const marked = trouble.packets.filter((p) => packetProblem(p, problemOf(diagnose(trouble.flows[p.flowId! - 1], trouble.names, en, trouble.lastTs)) ?? undefined));
assert.deepEqual(marked.map((p) => p.no), [2, 4, 6, 7, 35, 45, 54, 55, 59]);
assert.ok(english.packets.every((p) => packetProblem(p, undefined) === null));

// chunked 본문 뒤에 덧붙인 헤더가 있어도 다음 메시지를 잇는다
const chunkedOf = (tail: string) => parseHttp(reassemble([{ offset: 0, no: 1, data: bytesOf(`HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n${tail}`) }], 0), 'response');
assert.deepEqual(chunkedOf('X-A: 1\r\nX-B: 2\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n').map((r) => [r.status, r.state]), [[200, 'complete'], [304, 'complete']]);
assert.equal(chunkedOf('X-A: 1\r\n')[0].state, 'cut');

// 길이를 알리지 않은 응답도 잇다가 멈췄으면 그 까닭을 남긴다
const snappedOpen = reassemble([{ offset: 0, no: 1, data: bytesOf('HTTP/1.0 200 OK\r\n\r\nabc'), short: true }], 0);
assert.deepEqual([parseHttp(snappedOpen, 'response')[0].cutBy, open.cutBy], ['short', undefined]);

// 반올림해 1000ms가 되는 시간은 초로 적는다
assert.deepEqual([ko.timing.duration(999.7), en.timing.duration(999.7), en.timing.duration(999.4)], ['1.00초', '1.00 s', '999 ms']);

// 이더넷 + IPv4 프레임 (체크섬은 해석에 쓰지 않아 비워 둔다)
const be = (n: number) => [(n >> 8) & 255, n & 255];
const addr = (ip: string) => ip.split('.').map(Number);
const ipv4Of = (src: string, dst: string, proto: number, payload: number[]) => [0x45, 0, ...be(20 + payload.length), 0, 0, 0, 0, 64, proto, 0, 0, ...addr(src), ...addr(dst), ...payload];
const raw = (ts: number, ip: number[]) => ({ ts, linkType: 1, data: new Uint8Array([...new Array(12).fill(2), 8, 0, ...ip]), origLen: 14 + ip.length });
const tcpOf = (sp: number, dp: number, seq: number, ack: number, flags: number) => [...be(sp), ...be(dp), 0, 0, ...be(seq), 0, 0, ...be(ack), 0x50, flags, 0xff, 0xff, 0, 0, 0, 0];

// 오류 알림이 먼저 잡혀도 끝점은 원래 패킷의 양 끝이고, TCP 분석을 한다
const [me, server, router] = ['192.168.0.10', '203.0.113.7', '10.0.0.1'];
const syn = ipv4Of(me, server, 6, tcpOf(50000, 443, 1, 0, 0x02));
const noticed = new Session(en);
for (const r of [
  raw(1, ipv4Of(router, me, 1, [3, 1, 0, 0, 0, 0, 0, 0, ...syn.slice(0, 28)])),
  raw(2, syn),
  raw(2.02, ipv4Of(server, me, 6, tcpOf(443, 50000, 9, 2, 0x12))),
])
  noticed.add(r);
const [late] = noticed.flows;
assert.equal(noticed.flows.length, 1);
assert.deepEqual([late.a.addr, late.a.port, late.b.addr, late.b.port, late.app], [me, 50000, server, 443, 'TCP']);
assert.deepEqual(noticed.packets.map((p) => p.fromA), [false, true, false]);
assert.deepEqual([late.tcp?.syn, late.tcp?.synAck, phase(late, 'connect')], [true, true, 20]);

// DNS 조회 직후의 QUIC 대화도 조회 시간을 나눠 보여 준다
const looked = new Session(en);
for (const r of session.rawsOf(session.flows[4])) looked.add(r);
const answeredAt = looked.lastTs;
looked.add(raw(answeredAt + 0.01, ipv4Of(me, server, 17, [...be(50001), ...be(443), ...be(12), 0, 0, 0xc0, 0, 0, 1])));
const quic = looked.flows[1];
assert.equal(quic.app, 'QUIC');
assert.deepEqual(timing(quic).phases.map((p) => [p.kind, p.ms]), [['dns', quic.lookup!.ms]]);

// 샘플에 없는 헤더 모양은 프레임을 직접 만들어 확인한다. 주소는 문서용 대역이다.
const be16 = (n: number) => [n >> 8, n & 255];
const ethFrame = (type: number, body: number[]) => new Uint8Array([2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, ...be16(type), ...body]);
const loadFrames = (frames: Uint8Array[]) => {
  const s = new Session(en);
  frames.forEach((data, i) => s.add({ ts: i, linkType: 1, data, origLen: data.length }));
  return s;
};

// TCP 옵션(타임스탬프)은 데이터가 아니다
const request = bytesOf('GET /options HTTP/1.1\r\nHost: example.com\r\n\r\n');
const timestamps = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
const withOptions = loadFrames([
  ethFrame(0x0800, [
    0x45, 0, ...be16(20 + 32 + request.length), 0, 1, 0x40, 0, 64, 6, 0, 0, 192, 0, 2, 1, 198, 51, 100, 1,
    ...be16(50000), ...be16(80), 0, 0, 0, 1, 0, 0, 0, 1, 0x80, 0x18, ...be16(1000), 0, 0, 0, 0, ...timestamps,
    ...request,
  ]),
]).packets[0];
assert.equal(withOptions.tcp!.payloadLen, request.length);
assert.match(withOptions.summary, /^GET \/options/);

// IPv6: 확장 헤더를 건너뛰고 ICMPv6 핑을 읽는다
const host6 = (n: number) => [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, n];
const ip6Frame = (from: number, to: number, next: number, body: number[]) => ethFrame(0x86dd, [0x60, 0, 0, 0, ...be16(body.length), next, 64, ...host6(from), ...host6(to), ...body]);
// 길이가 8바이트보다 긴 hop-by-hop 헤더 (내용은 채움 옵션)
const hopByHop = [58, 1, 1, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const echo = (type: number) => [type, 0, 0, 0, 0, 7, 0, 1];
const ping6 = loadFrames([ip6Frame(1, 2, 0, [...hopByHop, ...echo(128)]), ip6Frame(2, 1, 0, [...hopByHop, ...echo(129)])]);
assert.deepEqual(
  ping6.packets.map((p) => [p.src, p.dst, p.proto, p.info?.icmp?.type, p.info?.icmp?.echo, p.fromA]),
  [
    ['2001:db8::1', '2001:db8::2', 'ICMPv6', 128, 'request', true],
    ['2001:db8::2', '2001:db8::1', 'ICMPv6', 129, 'reply', false],
  ],
);
assert.deepEqual(ping6.flows.map((f) => [f.app, f.packets.length]), [['PING', 2]]);

// IPv6 조각: 첫 조각만 안쪽을 읽고, 뒷조각의 데이터는 ICMPv6 헤더로 읽지 않는다
const fragment = (offsetAndMore: number) => [58, 0, ...be16(offsetAndMore), 0, 0, 0, 9];
const pieces = loadFrames([ip6Frame(1, 2, 44, [...fragment(1), ...echo(128)]), ip6Frame(1, 2, 44, [...fragment(185 << 3), ...echo(128)])]).packets;
assert.deepEqual(pieces.map((p) => [p.proto, p.info?.icmp?.type]), [['ICMPv6', 128], ['IPv6', undefined]]);
assert.equal(pieces[1].summary, en.ip.laterFragment);

const udpOf = (sp: number, dp: number, body: number[]) => [...be(sp), ...be(dp), ...be(8 + body.length), 0, 0, ...body];
const nameOf = (name: string) => [...name.split('.').flatMap((part) => [part.length, ...bytesOf(part)]), 0];
/** 주소(A)를 묻는 질문. answer가 있으면 그에 대한 답 */
const dnsOf = (id: number, question: string | null, answer?: [string, string]) => [
  ...be(id), answer ? 0x84 : 0, 0, ...be(question === null ? 0 : 1), ...be(answer ? 1 : 0), 0, 0, 0, 0,
  ...(question === null ? [] : [...nameOf(question), 0, 1, 0, 1]),
  ...(answer ? [...nameOf(answer[0]), 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...addr(answer[1])] : []),
];
const sessionOf = (list: [number, number[]][], L = en) => {
  const s = new Session(L);
  for (const [ts, ip] of list) s.add(raw(ts, ip));
  return s;
};
const toneAndTitle = (s: Session, f: Flow, now = s.lastTs) => diagnose(f, s.names, en, now).map((d) => [d.tone, d.title]);

{
  // 같은 포트로 여러 번 조회해도 조회 시간은 그 답을 부른 질문부터 잰다
  const lookupMs = (port: number, list: [number, 'ask' | 'answer', number, string][]) => {
    const last = list.at(-1)![0];
    const s = sessionOf([
      ...list.map(([ts, kind, id, name]): [number, number[]] => [
        ts,
        kind === 'ask' ? ipv4Of(me, router, 17, udpOf(port, port === 5353 ? port : 53, dnsOf(id, name))) : ipv4Of(router, me, 17, udpOf(port === 5353 ? port : 53, port, dnsOf(id, port === 5353 ? null : name, [name, server]))),
      ]),
      [last + 0.01, ipv4Of(me, server, 6, tcpOf(50010, 443, 1, 0, 0x02))],
    ]);
    assert.equal(s.flows.length, 2);
    return phase(s.flows[1], 'dns');
  };
  assert.equal(lookupMs(50002, [[0, 'ask', 1, 'a.example'], [60, 'ask', 2, 'b.example'], [60.02, 'answer', 2, 'b.example']]), 20);
  // 번호를 다시 써도 이미 답을 받은 질문과는 섞이지 않는다
  assert.equal(lookupMs(50002, [[0, 'ask', 1, 'a.example'], [0.03, 'answer', 1, 'a.example'], [60, 'ask', 1, 'a.example'], [60.02, 'answer', 1, 'a.example']]), 20);
  // mDNS는 번호가 늘 0이고 같은 이름을 되풀이해 묻는다
  assert.equal(lookupMs(5353, [[0, 'ask', 0, 'a.local'], [60, 'ask', 0, 'a.local'], [60.01, 'ask', 0, 'b.local'], [60.02, 'answer', 0, 'a.local']]), 20);
  // 답이 없어 같은 질문을 다시 보냈다면 처음 물은 때부터 잰다
  assert.equal(lookupMs(50002, [[0, 'ask', 1, 'a.example'], [1, 'ask', 1, 'a.example'], [1.02, 'answer', 1, 'a.example']]), 1020);
}

{
  // 핑을 새로 실행하면 순서 번호가 다시 1부터 시작한다: 앞선 실행의 응답이 나중의 무응답을 가리지 않는다
  const echoOf = (type: number, id: number, seq: number) => [type, 0, 0, 0, ...be(id), ...be(seq)];
  const runs: [number, number[]][] = [
    [0, ipv4Of(me, server, 1, echoOf(8, 7, 1))],
    [0.02, ipv4Of(server, me, 1, echoOf(0, 7, 1))],
    [10, ipv4Of(me, server, 1, echoOf(8, 8, 1))],
  ];
  const lostLater = sessionOf(runs);
  assert.deepEqual(toneAndTitle(lostLater, lostLater.flows[0], 20), [['warn', en.diag.pingLoss(1, 2)[0]]]);
  // 라우터의 알림도 그 알림이 가리키는 실행의 요청에만 해당한다
  const expired = ipv4Of(router, me, 1, [11, 0, 0, 0, 0, 0, 0, 0, ...ipv4Of(me, server, 1, echoOf(8, 7, 1))]);
  const noticedFirst = sessionOf([runs[0], [0.02, expired], runs[2]]);
  assert.equal(toneAndTitle(noticedFirst, noticedFirst.flows[0], 20)[0][1], en.diag.pingLoss(1, 2)[0]);
  // 왕복 시간도 같은 실행의 요청과 응답으로만 잰다
  const lateReply = sessionOf([...runs, [10.03, ipv4Of(server, me, 1, echoOf(0, 7, 1))]]);
  assert.deepEqual(timing(lateReply.flows[0]).phases.map((p) => [p.kind, Math.round(p.max!)]), [['rtt', 10030]]);
}

{
  // 대화를 시작한 쪽이 보낸 알림은 시작한 쪽에서 나간다
  const reply = ipv4Of(router, me, 17, udpOf(53, 50003, dnsOf(1, 'a.example', ['a.example', server])));
  const refusing = sessionOf([
    [0, ipv4Of(me, router, 17, udpOf(50003, 53, dnsOf(1, 'a.example')))],
    [6, reply],
    [6.001, ipv4Of(me, router, 1, [3, 3, 0, 0, 0, 0, 0, 0, ...reply])],
  ]);
  assert.deepEqual(refusing.packets.map((p) => [p.flowId, p.fromA]), [[1, true], [1, false], [1, true]]);
  assert.ok(!cellsOf(refusing, 3)[1].help!.includes(en.row.between));

  // 한 컴퓨터 안의 대화는 주소가 같아서, 알림을 보낸 쪽을 포트로 가린다
  const asking = ipv4Of('127.0.0.1', '127.0.0.1', 17, udpOf(50004, 9999, [1]));
  const inside = sessionOf([[0, asking], [0.001, ipv4Of('127.0.0.1', '127.0.0.1', 1, [3, 3, 0, 0, 0, 0, 0, 0, ...asking])]]);
  assert.deepEqual(inside.packets.map((p) => [p.flowId, p.fromA]), [[1, true], [1, false]]);
}

/** 요청과 응답을 한 패킷씩 담은 TCP 대화 */
const httpTalk = (up: string, down: string) => {
  const s = sessionOf([
    [0, ipv4Of(me, server, 6, tcpOf(50005, 80, 0, 0, 0x02))],
    [0.01, ipv4Of(server, me, 6, tcpOf(80, 50005, 0, 1, 0x12))],
    [0.02, ipv4Of(me, server, 6, [...tcpOf(50005, 80, 1, 1, 0x18), ...bytesOf(up)])],
    [0.03, ipv4Of(server, me, 6, [...tcpOf(80, 50005, 1, 1 + up.length, 0x18), ...bytesOf(down)])],
  ]);
  return httpConversation(s.flows[0]).exchanges.map((x) => [x.request?.path, x.interim.map((r) => r.status), x.response?.status, x.response?.state, x.response?.body.length]);
};

// 101은 최종 응답이고, 그 뒤에 오가는 것은 HTTP로 읽지 않는다
assert.deepEqual(
  httpTalk('GET /chat HTTP/1.1\r\nUpgrade: websocket\r\n\r\nGET /inside HTTP/1.1\r\n\r\n', 'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nHTTP/1.1 200 OK\r\n\r\n'),
  [['/chat', [100], 101, 'complete', 0]],
);
for (const L of [ko, en]) {
  assert.notEqual(statusField(L.http, '101', '').help, statusField(L.http, '100', '').help);
  assert.ok(statusField(L.http, '101', '').help);
}

// CONNECT가 성공하면 그 뒤는 터널 안의 데이터이지 본문이 아니다
assert.deepEqual(httpTalk('CONNECT a.example:443 HTTP/1.1\r\n\r\nGET /inside HTTP/1.1\r\n\r\n', 'HTTP/1.1 200 Connection established\r\n\r\n\x16\x03\x03'), [['a.example:443', [], 200, 'complete', 0]]);
// 거절되면 터널이 없으므로 본문도 다음 요청도 그대로 읽는다
assert.deepEqual(
  httpTalk('CONNECT a.example:443 HTTP/1.1\r\n\r\nCONNECT a.example:443 HTTP/1.1\r\n\r\n', 'HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 2\r\n\r\nnoHTTP/1.1 200 OK\r\n\r\n\x16\x03'),
  [['a.example:443', [], 407, 'complete', 2], ['a.example:443', [], 200, 'complete', 0]],
);

{
  // 크기를 줄여 달라는 알림은 도달하지 못했다는 경고가 아니다
  const sent = ipv4Of(me, server, 6, tcpOf(50006, 443, 1, 0, 0x02));
  const noticeOf = (code: number, about: number[]) => ipv4Of(router, me, 1, [3, code, 0, 0, 0, 0, 5, 120, ...about]);
  for (const about of [sent, []]) {
    const list = (codes: number[]) => {
      const s = sessionOf(codes.map((code, i) => [i / 100, noticeOf(code, about)]));
      assert.equal(s.flows.length, 1);
      return toneAndTitle(s, s.flows[0]);
    };
    assert.deepEqual(list([4]), [['info', en.diag.tooBig[0]]]);
    assert.deepEqual(list([4, 3]), [['info', en.diag.portUnreachable[0]], ['info', en.diag.tooBig[0]]]);
    assert.deepEqual(list([4, 1]), [['warn', en.diag.unreachable[0]], ['info', en.diag.tooBig[0]]]);
  }
}

{
  // 질문 없이 온 mDNS 답은 답에 적힌 이름으로 부른다
  const announced = sessionOf([[0, ipv4Of(server, '224.0.0.251', 17, udpOf(5353, 5353, dnsOf(0, null, ['printer.local', server])))]]);
  assert.equal(announced.packets[0].summary, en.dns.resolved('printer.local', server, 0));
  assert.match(announced.packets[0].layers.at(-1)!.brief, /printer\.local/);
  assert.equal(flowTitle(announced.flows[0], announced.names, en), en.flow.lookup('printer.local'));
  // 다른 종류의 답이 먼저 와도 주소는 그 주소의 이름과 함께 말한다
  const service = [...nameOf('_ipp.local'), 0, 12, 0, 1, 0, 0, 0, 60, ...be(nameOf('my.local').length), ...nameOf('my.local')];
  const both = dnsOf(0, null, ['printer.local', server]);
  const mixed = sessionOf([[0, ipv4Of(server, '224.0.0.251', 17, udpOf(5353, 5353, [...both.slice(0, 6), 0, 2, ...both.slice(8, 12), ...service, ...both.slice(12)]))]]);
  assert.equal(mixed.packets[0].summary, en.dns.resolved('printer.local', server, 0));
}

{
  // 거부된 뒤 같은 순서 번호로 다시 보낸 연결 요청은 같은 시도이고, 다른 번호면 새 대화다
  const synOf = (seq: number) => ipv4Of(me, server, 6, tcpOf(50007, 8081, seq, 0, 0x02));
  const rstOf = (seq: number) => ipv4Of(server, me, 6, tcpOf(8081, 50007, 0, seq + 1, 0x14));
  const refused = sessionOf([[0, synOf(5)], [0.001, rstOf(5)], [0.5, synOf(5)], [0.501, rstOf(5)], [1, synOf(5)], [1.001, rstOf(5)], [2, synOf(900)], [2.001, rstOf(900)]]);
  assert.deepEqual(refused.flows.map((f) => f.packets.length), [6, 2]);
  for (const f of refused.flows) assert.deepEqual(toneAndTitle(refused, f), [['bad', en.diag.refused(8081)[0]]]);
  assert.deepEqual(refused.packets.slice(0, 4).map((p) => p.summary), [en.tcp.syn, en.tcp.rstRefused, en.tcp.synAgain, en.tcp.rstRefused]);
  // 앞의 요청은 거부라는 답을 받았으니 사라진 것이 아니다
  assert.ok(playback(refused.flows[0]).trips.every((t) => t.fate === 'arrived'));
  // 다시 보낸 요청이 받아들여지면 정상 연결이다
  const accepted = sessionOf([[0, synOf(5)], [0.001, rstOf(5)], [0.5, synOf(5)], [0.501, ipv4Of(server, me, 6, tcpOf(8081, 50007, 70, 6, 0x12))], [0.502, ipv4Of(me, server, 6, tcpOf(50007, 8081, 6, 71, 0x10))]]);
  assert.equal(accepted.flows.length, 1);
  assert.deepEqual(toneAndTitle(accepted, accepted.flows[0]), [['ok', en.diag.connected[0]]]);
  assert.ok(!flowStatus(accepted.flows[0], en).some((c) => c.label === en.flow.reset));
}

{
  // 머리말도 다 읽지 못하고 끝난 파일은 캡처 파일이 아니다
  const endOf = (bytes: Uint8Array) => {
    const reader = new CaptureReader();
    for (const b of bytes) reader.push(Uint8Array.of(b));
    reader.end();
  };
  const notCapture = (e: unknown) => e instanceof CaptureError && e.code === 'format';
  const ng = new Uint8Array([0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0, 0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, 28, 0, 0, 0]);
  for (const size of [0, 1, 3, 4, 23]) assert.throws(() => endOf(sample.subarray(0, size)), notCapture, String(size));
  for (const size of [4, 11, 12, 27]) assert.throws(() => endOf(ng.subarray(0, size)), notCapture, String(size));
  // 패킷이 없어도 머리말이 온전하면 캡처 파일이다
  endOf(sample.subarray(0, 24));
  endOf(ng);
}

{
  // 있어야 할 본문을 하나도 읽지 못한 것과, 본문이 원래 없는 것은 다르다
  const replyOf = (head: string, stopped?: 'gap', method = 'GET') => parseHttp({ ...reassemble([{ offset: 0, no: 1, data: bytesOf(`HTTP/1.1 ${head}\r\n\r\n`) }], 0), stopped }, 'response', [method])[0];
  assert.ok(bodyMissing(replyOf('200 OK\r\nContent-Length: 1000')));
  assert.ok(bodyMissing(replyOf('200 OK\r\nTransfer-Encoding: chunked')));
  assert.ok(bodyMissing(replyOf('200 OK', 'gap')));
  assert.ok(!bodyMissing(replyOf('200 OK\r\nContent-Length: 0')));
  assert.ok(!bodyMissing(replyOf('304 Not Modified')));
  assert.ok(!bodyMissing(replyOf('200 OK\r\nContent-Length: 1000', undefined, 'HEAD')));
  assert.ok(!bodyMissing(partial));
  for (const L of [ko, en]) assert.equal(new Set([L.msg.facts(1, null, true), L.msg.facts(1, null, false), L.msg.facts(1, '1', false)]).size, 3);
}

{
  // 종류 이름 속에 xml이나 text가 들어 있을 뿐인 문서는 내용을 보고 정한다
  const zip = new Uint8Array([0x50, 0x4b, 3, 4, 20, 0, 6, 0, 8, 0, 0, 0, 33, 0, 0xdf, 0xa4, 0xd2, 0x6c, 0x5a, 1, 0, 0, 0x20, 5, 0, 0]);
  const office = 'application/vnd.openxmlformats-officedocument';
  for (const contentType of [`${office}.wordprocessingml.document`, `${office}.spreadsheetml.sheet`, 'application/vnd.oasis.opendocument.text']) {
    assert.ok(!isText({ contentType, body: zip }), contentType);
  }
  // 글자라고 밝힌 종류는 내용과 상관없이 글자다
  for (const contentType of ['text/html; charset=euc-kr', 'TEXT/plain', 'application/json', 'application/problem+json; charset=utf-8', 'application/xml', 'image/svg+xml', 'application/xhtml+xml', 'application/x-javascript', 'application/x-www-form-urlencoded']) {
    assert.ok(isText({ contentType, body: zip }), contentType);
  }
  assert.ok(isText({ contentType: 'application/x-ndjson', body: bytesOf('{"a":1}\n') }));
}

// 그림은 한도 안에서 선명하게 그리되, 읽을 수 없게 줄이지는 않는다
assert.deepEqual([500, 15000, 15001, 30000, 30001, 72000].map(imageScale), [2, 2, 1, 1, null, null]);

{
  // 하나일 때는 단수로 적는다
  assert.equal(en.ui.exportFooter(1, 1), 'WireSalmon · 1 packet');
  assert.equal(en.ui.exportFooter(20, 10), 'WireSalmon · first 10 of 20 packets');
  const one = [en.packet.bytes(1), en.data.sent(1), en.data.sentKnown('web', 1, 'HTTP'), en.data.sentQuic(1), en.tcp.encryptedChunk(1), en.tcp.httpChunk(1)];
  for (const said of one) assert.match(said, /^1 (more )?byte( |$)/);
  assert.deepEqual([en.packet.bytes(0), en.data.sent(2)], ['0 bytes', '2 bytes of data']);
}

console.log('all checks passed');
