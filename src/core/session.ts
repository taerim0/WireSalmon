import type { Messages } from '../i18n/index.ts';
import { createDissector, KNOWN_PORTS } from './dissect.ts';
import type { RawPacket } from './reader.ts';
import type { Flow, Packet } from './types.ts';

const SYN = 0x02;
const ACK = 0x10;
const FIN = 0x01;
const RST = 0x04;

/** DNS 답을 받고 이 시간(초) 안에 시작한 연결만 그 조회와 이어진 것으로 본다 */
const LOOKUP_WINDOW = 5;

/**
 * 이미 지나간 구간의 데이터가 이 시간(초) 안에 뒤따라오면 재전송이 아니라 순서가 바뀐 것으로 본다.
 * 재전송은 응답을 기다린 뒤에야 일어나므로 이렇게 빨리 올 수 없다. Wireshark와 같은 기준이다.
 */
const OUT_OF_ORDER_WINDOW = 0.003;

const isServerPort = (port: number) => port < 1024 || port in KNOWN_PORTS;
/** 순서 번호는 32비트에서 한 바퀴 돌 수 있어서 차이로 비교한다 */
const seqAtMost = (a: number, b: number) => ((b - a) | 0) >= 0;

/** 캡처 하나를 통째로 담는 그릇: 패킷을 해석하고 대화 단위로 묶는다 */
export class Session {
  packets: Packet[] = [];
  flows: Flow[] = [];
  /** DNS 답변 등에서 알아낸 IP → 이름 */
  names: Map<string, string>;
  /** 캡처를 열기 전부터 아는 이름. 학습 샘플에만 있다. */
  private known: (L: Messages) => [string, string][];
  t0 = 0;
  /** 마지막 패킷의 시각. 아직 답이 없는지 판단하는 기준이 된다. */
  lastTs = 0;
  private byKey = new Map<string, Flow>();
  private raws: RawPacket[] = [];
  /** DNS 답변으로 알아낸 주소 → 그 조회에 걸린 시간 */
  private lookups = new Map<string, NonNullable<Flow['lookup']> & { ts: number }>();
  /** 아직 답이 오지 않은 DNS 질문(대화, 질문 번호, 이름) → 물은 시각 */
  private queryTs = new Map<string, number>();
  private L: Messages;
  private dissect: ReturnType<typeof createDissector>;

  constructor(L: Messages, known: (L: Messages) => [string, string][] = () => []) {
    this.L = L;
    this.known = known;
    this.names = new Map(known(L));
    this.dissect = createDissector(L);
  }

  /** 같은 캡처를 다른 언어로 다시 해석한다. 패킷 번호와 대화 번호는 그대로 유지된다. */
  /** 대화에 든 패킷의 원본 (공유 링크를 만들 때 쓴다) */
  rawsOf(flow: Flow): RawPacket[] {
    return flow.packets.map((p) => this.raws[p.no - 1]);
  }

  relocalize(L: Messages) {
    const raws = this.raws;
    this.L = L;
    this.dissect = createDissector(L);
    this.packets = [];
    this.flows = [];
    this.names = new Map(this.known(L));
    this.byKey = new Map();
    this.lookups = new Map();
    this.queryTs = new Map();
    this.raws = [];
    for (const raw of raws) this.add(raw);
  }

  add(raw: RawPacket): Packet {
    const p = this.dissect(raw, this.packets.length + 1);
    this.raws.push(raw);
    if (this.packets.length === 0) this.t0 = raw.ts;
    this.packets.push(p);
    this.lastTs = raw.ts;
    // 같은 주소를 여러 사이트가 함께 쓰므로 가장 최근에 알게 된 이름을 따른다
    for (const [ip, name] of p.names ?? []) this.names.set(ip, name);

    let flow = this.byKey.get(p.flowKey);
    const synOnly = p.tcp !== undefined && (p.tcp.flags & (SYN | ACK)) === SYN;
    // 같은 포트 쌍을 다시 쓰는 새 연결. 다만 Windows는 거부당해도 같은 순서 번호로 몇 번 더 요청하는데, 이것은 같은 시도다.
    if (flow?.tcp && synOnly && (flow.tcp.rst || flow.tcp.fin.a || flow.tcp.fin.b)) {
      const side = p.src === flow.a.addr && p.srcPort === flow.a.port ? 'a' : 'b';
      if (!flow.tcp.syn || flow.tcp.synAck || flow.tcp.isn[side] !== p.tcp!.seq) flow = undefined;
    }
    if (!flow) {
      flow = this.createFlow(p);
      this.byKey.set(p.flowKey, flow);
      this.flows.push(flow);
    }

    p.flowId = flow.id;
    // 오류 알림에는 포트가 없어 주소만 본다. 양쪽 주소가 같으면, 문제가 된 패킷을 받은 쪽이 알림을 보낸 것이다.
    const port = !p.about ? p.srcPort : flow.a.addr === flow.b.addr ? p.about.dstPort : flow.a.port;
    p.fromA = p.fromClient ?? (p.src === flow.a.addr && port === flow.a.port);
    flow.packets.push(p);
    flow.bytes += p.origLen;
    flow.lastTs = p.ts;
    if (p.appLabel && (flow.app === 'TCP' || flow.app === 'UDP' || flow.app === p.proto)) flow.app = p.appLabel;
    if (p.host && !flow.host) flow.host = p.host;
    // ICMP 오류 알림처럼 TCP가 아닌 패킷이 TCP 대화에 들어올 수도, 먼저 올 수도 있다
    if (p.tcp) {
      flow.tcp ??= { syn: false, synAck: false, established: false, fin: { a: false, b: false }, rst: false, isn: {}, maxEnd: {}, maxEndTs: {}, dataBytes: 0, retransmits: 0, outOfOrder: 0, lastAck: {}, dupAcks: { a: 0, b: 0 }, window: {}, zeroWindows: 0 };
      this.tcpStep(flow, p);
    }
    if (p.info?.dns) {
      const question = `${flow.id}|${p.info.dns.id}|${p.host?.toLowerCase()}`;
      if (!p.info.dns.response) {
        // 같은 번호로 다시 물었으면 처음 물은 때부터 잰다. mDNS는 번호가 늘 0이라 다시 물은 것인지 알 수 없어 마지막 질문을 따른다.
        if (p.proto === 'mDNS' || !this.queryTs.has(question)) this.queryTs.set(question, p.ts);
      } else {
        const asked = this.queryTs.get(question);
        this.queryTs.delete(question);
        if (asked !== undefined) for (const [ip, name] of p.names ?? []) this.lookups.set(ip, { name, ms: (p.ts - asked) * 1000, flowId: flow.id, ts: p.ts });
      }
    }
    return p;
  }

  private createFlow(p: Packet): Flow {
    // 오류 알림이 먼저 잡혔으면 알림을 보낸 라우터가 아니라 원래 패킷의 양 끝이 이 대화의 상대다
    const ends = p.about ?? p;
    let a: Flow['a'] = { addr: ends.src, port: ends.srcPort, name: this.names.get(ends.src) };
    let b: Flow['b'] = { addr: ends.dst, port: ends.dstPort, name: this.names.get(ends.dst) };
    // 대화를 시작한 쪽을 왼쪽(a)에 둔다. 응답부터 캡처된 경우 뒤집는다.
    const synAck = p.tcp !== undefined && (p.tcp.flags & (SYN | ACK)) === (SYN | ACK);
    const looksLikeReply = ends.srcPort !== undefined && ends.dstPort !== undefined && isServerPort(ends.srcPort) && !isServerPort(ends.dstPort);
    const synOnly = p.tcp !== undefined && (p.tcp.flags & (SYN | ACK)) === SYN;
    if (synAck || (looksLikeReply && !synOnly)) [a, b] = [b, a];
    const flow: Flow = { id: this.flows.length + 1, key: p.flowKey, app: p.appLabel ?? p.about?.proto ?? p.proto, a, b, packets: [], bytes: 0, firstTs: p.ts, lastTs: p.ts };
    if (p.appLabel === 'DHCP') {
      flow.a = { addr: '', label: this.L.dhcp.client };
      flow.b = { addr: '', label: this.L.dhcp.server };
    }
    if (p.tcp || p.about?.proto === 'TCP' || p.proto === 'QUIC') {
      // 바로 직전의 조회만 이 대화를 위한 것으로 본다
      const lookup = this.lookups.get(b.addr);
      if (lookup && p.ts - lookup.ts <= LOOKUP_WINDOW) flow.lookup = lookup;
    }
    return flow;
  }

  private tcpStep(flow: Flow, p: Packet) {
    const m = this.L.tcp;
    const s = flow.tcp!;
    const t = p.tcp!;
    const me = p.fromA ? 'a' : 'b';
    const peer = p.fromA ? 'b' : 'a';
    if (s.isn[me] === undefined) s.isn[me] = t.seq;
    if (t.flags & SYN && s.maxEnd[me] === undefined) s.maxEnd[me] = (t.seq + 1) >>> 0;

    const tcpLayer = p.layers.find((l) => l.id === 'tcp');
    if (tcpLayer) {
      const relSeq = (t.seq - s.isn[me]!) >>> 0;
      const relAck = t.flags & ACK && s.isn[peer] !== undefined ? (t.ack - s.isn[peer]!) >>> 0 : undefined;
      tcpLayer.fields.splice(3, 0, { label: m.relative, value: m.relativeValue(relSeq, relAck), help: m.relativeHelp });
    }

    // 연결 유지 확인(keep-alive): 이미 보낸 마지막 바이트 자리를 다시 찔러 본다. 재전송과 구별한다.
    const sent = s.maxEnd[me];
    const keepAlive = sent !== undefined && t.payloadLen <= 1 && !(t.flags & (SYN | FIN | RST)) && t.seq === (sent - 1) >>> 0;
    // 창 탐색: 상대가 "받을 공간 없음"이라고 한 동안, 공간이 생겼는지 1바이트로 찔러 본다
    const windowProbe = t.payloadLen === 1 && s.window[peer] === 0 && !(t.flags & (SYN | FIN | RST));
    let retransmit = false;
    let outOfOrder = false;
    if (t.payloadLen > 0 && !keepAlive && !windowProbe) {
      const end = (t.seq + t.payloadLen) >>> 0;
      if (s.maxEnd[me] !== undefined && seqAtMost(end, s.maxEnd[me]!)) {
        if (p.ts - (s.maxEndTs[me] ?? -Infinity) < OUT_OF_ORDER_WINDOW) {
          outOfOrder = true;
          s.outOfOrder++;
          s.dataBytes += t.payloadLen;
        } else {
          retransmit = true;
          p.resent = true;
          s.retransmits++;
        }
      } else {
        s.maxEnd[me] = end;
        s.maxEndTs[me] = p.ts;
        s.dataBytes += t.payloadLen;
      }
    }

    if (t.flags & RST) {
      s.rst = true;
      p.stage = 'close';
      // 연결 요청에 대한 답으로 온 RST는 끊은 것이 아니라 처음부터 받지 않은 것이다
      p.summary = s.syn && !s.synAck && s.synFromA !== p.fromA ? m.rstRefused : m.rst;
    } else if (t.flags & SYN) {
      p.stage = 'open';
      if (t.flags & ACK) {
        // 거부된 뒤 다시 보낸 요청이 받아들여졌다
        if ((flow.packets.at(-2)?.tcp?.flags ?? 0) & SYN) s.rst = false;
        s.synAck = true;
        p.summary = m.synAck;
      } else {
        p.summary = s.rst ? m.synAgain : s.syn ? m.synRetry : m.syn;
        // 거부된 요청은 도착해서 답을 받은 것이라, 사라져서 다시 보낸 것과 구별한다
        if (s.syn && !s.rst) p.resent = true;
        s.syn = true;
        s.synFromA = p.fromA;
      }
    } else if (t.flags & FIN) {
      s.fin[me] = true;
      p.stage = 'close';
      if (t.payloadLen === 0) p.summary = m.fin;
    } else if (keepAlive) {
      p.stage = 'data';
      p.summary = m.keepAlive;
    } else if (windowProbe) {
      p.stage = 'data';
      p.summary = m.windowProbe;
    } else if (t.payloadLen === 0) {
      const previous = s.window[me];
      // 같은 확인 번호를 되풀이하면 "그 다음 것이 아직 안 왔다"는 뜻이다 (중복 ACK)
      const waiting = s.maxEnd[peer] !== undefined && !seqAtMost(s.maxEnd[peer]!, t.ack);
      const duplicate = s.lastAck[me] === t.ack && waiting && t.window === previous && t.window > 0;
      s.dupAcks[me] = duplicate ? s.dupAcks[me] + 1 : 0;
      if (s.synAck && !s.established && p.fromA) {
        s.established = true;
        p.stage = 'open';
        p.summary = m.established;
      } else {
        p.stage = s.fin.a || s.fin.b ? 'close' : 'data';
        if (t.window === 0) {
          if (previous !== 0) s.zeroWindows++;
          p.summary = m.zeroWindow;
        } else if (previous === 0) p.summary = m.windowUpdate;
        else if (duplicate) p.summary = m.dupAck(s.dupAcks[me]);
        else p.summary = m.ackOnly;
      }
    } else {
      p.stage = 'data';
      if (!p.appLabel || p.layers.at(-1)?.id === 'data') {
        if (flow.app === 'HTTPS' || flow.app === 'TLS') p.summary = m.encryptedChunk(t.payloadLen);
        else if (flow.app === 'HTTP') p.summary = m.httpChunk(t.payloadLen);
      }
    }
    if (t.payloadLen > 0 && s.synAck) s.established = true;
    // 중복 ACK를 세 번 받고 바로 다시 보낸 것은 타임아웃을 기다리지 않은 "빠른 재전송"이다
    if (retransmit) p.summary = (s.dupAcks[peer] >= 3 ? m.fastRetransmit : m.retransmit)(p.summary);
    if (outOfOrder) p.summary = m.outOfOrder(p.summary);
    if (t.flags & ACK) s.lastAck[me] = t.ack;
    if (!(t.flags & SYN)) s.window[me] = t.window;
  }
}
