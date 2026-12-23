// 대화를 재생하기 위해, 패킷마다 언제 떠나서 언제 도착했는지를 어림한다.
// 캡처에는 한 곳에서 본 시각만 있다. 그래서 왕복 시간을 재어 절반을 가는 시간으로 본다.
import type { Messages } from '../i18n/index.ts';
import type { Flow, Packet } from './types.ts';

const FIN = 1;
const SYN = 2;
const RST = 4;
const ACK = 16;

export interface Trip {
  packet: Packet;
  fromA: boolean;
  /** 대화의 첫 패킷이 잡힌 때부터 잰 시각 (ms) */
  depart: number;
  arrive: number;
  /** lost: 나중에 다시 보낸 것으로 보아 사라진 듯하다. unknown: 상대에게서 온 것이 하나도 없어 도착했는지 알 수 없다. */
  fate: 'arrived' | 'lost' | 'unknown';
  /** 떠나는 재생 위치 */
  leaves: number;
  /** 이 패킷을 보여 줄 재생 위치. 막 떠나 길 위에 있고, 다음 패킷은 아직 떠나지 않은 때이다. */
  shown: number;
}

/** 재생 시간의 한 토막. 오간 것 없이 기다리기만 한 토막은 줄여서 재생한다. */
interface Part {
  at: number;
  from: number;
  real: number;
  length: number;
  idle: boolean;
}

export interface Playback {
  /** 떠난 순서 */
  trips: Trip[];
  /** 캡처한 쪽으로 보이는 상대 */
  near: 'a' | 'b';
  /** 왕복 시간 (ms). 답이 하나도 없으면 잴 수 없다. */
  rtt: number | null;
  oneWay: number;
  parts: Part[];
  /** 재생 시간 전체 (줄인 ms) */
  length: number;
}

/** 왕복 시간을 잴 수 없을 때 쓰는 가는 시간 (ms) */
const UNKNOWN = 10;
/** 사라진 패킷은 가는 길의 이만큼에서 사라지는 것으로 그린다 */
export const LOST_AT = 0.55;

/** 보낸 데이터를 상대가 확인해 주기까지 걸린 가장 짧은 시간. 양쪽 방향을 따로 잰다. */
function tcpRtt(packets: Packet[]): { a: number; b: number } {
  const best = { a: Infinity, b: Infinity };
  const waiting: Record<'a' | 'b', { end: number; ts: number }[]> = { a: [], b: [] };
  for (const p of packets) {
    if (!p.tcp) continue;
    const from = p.fromA === false ? 'b' : 'a';
    const to = from === 'a' ? 'b' : 'a';
    if (p.tcp.flags & ACK) {
      waiting[to] = waiting[to].filter((sent) => {
        if (((p.tcp!.ack - sent.end) | 0) < 0) return true;
        best[to] = Math.min(best[to], (p.ts - sent.ts) * 1000);
        return false;
      });
    }
    // 다시 보낸 것은 어느 쪽에 대한 확인인지 알 수 없어서 재지 않는다
    const size = p.tcp.payloadLen + (p.tcp.flags & (SYN | FIN) ? 1 : 0);
    if (p.resent) waiting[from] = [];
    else if (size) waiting[from].push({ end: (p.tcp.seq + size) >>> 0, ts: p.ts });
  }
  return best;
}

/** 캡처한 쪽에서 보면 상대의 확인은 늦게, 자기 확인은 곧바로 나온다. 그래서 더 긴 쪽이 왕복 시간이다. */
function measure(flow: Flow, packets: Packet[]): { near: 'a' | 'b'; rtt: number | null } {
  if (flow.tcp) {
    const { a, b } = tcpRtt(packets);
    const near = a === Infinity && b < Infinity ? 'b' : b < Infinity && b > a ? 'b' : 'a';
    const rtt = near === 'a' ? a : b;
    return { near, rtt: rtt > 0 && rtt < Infinity ? rtt : null };
  }
  let rtt = Infinity;
  for (let i = 1; i < packets.length; i++) {
    const gap = (packets[i].ts - packets[i - 1].ts) * 1000;
    if (packets[i - 1].fromA !== false && packets[i].fromA === false && gap > 0) rtt = Math.min(rtt, gap);
  }
  return { near: 'a', rtt: rtt < Infinity ? rtt : null };
}

/** 다시 보낸 패킷을 보고, 앞서 보냈다가 사라진 것으로 보이는 패킷을 찾는다 */
function lostPackets(packets: Packet[], nearA: boolean): Set<Packet> {
  const lost = new Set<Packet>();
  const sent: Packet[] = [];
  for (const p of packets) {
    // 상대가 보낸 것은 이쪽에 도착했으니 잡힌 것이다
    if (!p.tcp || (p.fromA !== false) !== nearA) continue;
    if (p.resent) {
      const syn = p.tcp.flags & SYN;
      for (let i = sent.length - 1; i >= 0; i--) {
        const q = sent[i].tcp!;
        const by = (p.tcp.seq - q.seq) | 0;
        if ((q.flags & SYN) === syn && (syn ? by === 0 : by >= 0 && by < q.payloadLen)) {
          lost.add(sent[i]);
          break;
        }
      }
    }
    if (p.tcp.payloadLen || p.tcp.flags & SYN) sent.push(p);
  }
  return lost;
}

export function playback(flow: Flow, packets: Packet[] = flow.packets): Playback {
  const { near, rtt } = measure(flow, packets);
  const oneWay = rtt === null ? UNKNOWN : rtt / 2;
  const nearA = near === 'a';
  const lost = lostPackets(packets, nearA);
  const answered = packets.some((p) => (p.fromA !== false) !== nearA);
  const trips = packets
    .map((packet): Trip => {
      const fromA = packet.fromA !== false;
      const seen = (packet.ts - flow.firstTs) * 1000;
      const sentHere = fromA === nearA;
      return {
        packet,
        fromA,
        depart: sentHere ? seen : seen - oneWay,
        arrive: sentHere ? seen + oneWay : seen,
        fate: lost.has(packet) ? 'lost' : answered ? 'arrived' : 'unknown',
        leaves: 0,
        shown: 0,
      };
    })
    .sort((x, y) => x.depart - y.depart || x.packet.no - y.packet.no);

  const parts: Part[] = [];
  let length = 0;
  const add = (from: number, to: number, idle: boolean) => {
    const real = to - from;
    const part = { at: length, from, real, length: idle ? oneWay * 2 : real, idle };
    parts.push(part);
    length += part.length;
  };
  let from = trips[0].depart;
  let end = trips[0].arrive;
  for (const trip of trips) {
    if (trip.depart - end > oneWay * 3) {
      add(from, end, false);
      add(end, trip.depart, true);
      from = trip.depart;
    }
    end = Math.max(end, trip.arrive);
  }
  add(from, end, false);

  let k = 0;
  trips.forEach((trip, i) => {
    while (k + 1 < parts.length && parts[k + 1].from <= trip.depart) k++;
    trip.leaves = parts[k].at + trip.depart - parts[k].from;
    const next = trips[i + 1]?.depart ?? Infinity;
    trip.shown = trip.leaves + Math.min(oneWay * 0.35, (next - trip.depart) * 0.9);
  });
  return { trips, near, rtt, oneWay, parts, length };
}

/** 재생 위치에 해당하는 실제 시각. 기다리기만 한 때라면 그 길이도 알려 준다. */
export function realTime(play: Playback, at: number): { t: number; idle: number } {
  const part = play.parts.findLast((p) => p.at <= at) ?? play.parts[0];
  return { t: part.from + Math.min(1, (at - part.at) / part.length) * part.real, idle: part.idle && at < play.length ? part.real : 0 };
}

/** 날아가는 패킷에 붙일 짧은 이름 */
export function shortName(p: Packet, L: Messages): string {
  const m = L.play.names;
  const { http, dns, icmp, arp, tlsHello } = p.info ?? {};
  if (p.tcp) {
    const { flags, payloadLen } = p.tcp;
    if (flags & RST) return m.reset;
    if (flags & SYN) return flags & ACK ? m.accept : m.connect;
    if (http?.method) return cut(`${http.method} ${http.path ?? ''}`);
    if (http?.status) return cut(`${http.status} ${http.reason ?? ''}`);
    if (tlsHello) return m.hello;
    if (payloadLen) return m.data(payloadLen.toLocaleString(L.tag));
    return flags & FIN ? m.finish : m.ack;
  }
  if (dns) return dns.response ? m.answer : m.question;
  if (arp) return arp === 'request' ? m.question : m.answer;
  if (icmp?.echo) return icmp.echo === 'request' ? m.ping : m.pong;
  return p.proto;
}

const cut = (text: string) => (text.length > 22 ? `${text.slice(0, 21)}…` : text.trim());
