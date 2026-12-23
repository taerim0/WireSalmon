import type { Messages } from '../i18n/index.ts';
import { endpointName } from './describe.ts';
import { KNOWN_PORTS } from './dissect.ts';
import type { Field, Flow, Packet } from './types.ts';

const RST = 0x04;

/** 표에서 눈에 띄게 표시할 패킷인지. 연결을 끊는 RST는 정상적인 마무리에도 쓰이므로 대화에 문제가 있을 때만 표시한다. */
export function packetProblem(p: Packet, flowProblem: 'bad' | 'warn' | undefined): 'bad' | 'warn' | null {
  const status = p.info?.http?.status ?? 0;
  if (status >= 500) return 'bad';
  if (p.tcp && p.tcp.flags & RST && flowProblem) return flowProblem;
  if (p.resent || status >= 400 || (p.info?.dns?.response && p.info.dns.rcode > 0)) return 'warn';
  return null;
}

/** 표의 한 줄을 칸마다 설명한다. before는 캡처에서 바로 앞에 잡힌 패킷이다. */
export function explainRow(p: Packet, before: Packet | undefined, flow: Flow, names: Map<string, string>, t0: number, L: Messages): Field[] {
  const m = L.row;

  const side = (label: string, addr: string, port: number | undefined, isA: boolean): Field => {
    const end = isA ? flow.a : flow.b;
    const known = end.addr === addr;
    const name = known ? endpointName(end, names) : (names.get(addr) ?? addr);
    const help: string[] = [];
    if (addr === '255.255.255.255' || /^ff:ff:ff:ff:ff:ff$/i.test(addr)) help.push(m.everyone);
    else if (/^(22[4-9]|23\d)\.|^ff[0-9a-f]{2}:/i.test(addr)) help.push(m.group);
    else if (addr === '0.0.0.0' || addr === '::') help.push(m.noAddress);
    else if (end.label) help.push(m.labeled(end.label));
    else if (name !== addr) help.push(m.named(name));
    else if (known) help.push(isA ? m.starter : m.answerer);
    // 경로 추적의 답처럼, 대화하는 두 상대가 아닌 장비가 알림을 보내기도 한다
    else if (p.info?.icmp) help.push(m.between);
    if (port !== undefined) help.push(KNOWN_PORTS[port] ? m.portKnown(port, KNOWN_PORTS[port], L.ports[port]) : isA ? m.portPicked(port) : m.portOther(port));
    return { label, value: name === addr ? addr : `${name} (${addr})`, help: help.join(' ') };
  };

  const time = () => {
    if (!before) return m.firstTime;
    const gap = p.ts - before.ts;
    if (gap < 0) return m.earlier;
    return `${m.since((p.ts - t0).toFixed(3))} ${gap < 0.0005 ? m.sameTime : m.gap(gap.toFixed(3))}`;
  };

  const size = () => {
    const help: string[] = [];
    if (!p.tcp) help.push(m.sizeAll);
    else if (p.tcp.payloadLen === 0) help.push(m.sizeEmpty);
    else {
      const head = p.tcp.payloadStart;
      const padding = p.origLen - head - p.tcp.payloadLen;
      help.push(m.sizeParts(L.ui.bytes(head), L.ui.bytes(p.tcp.payloadLen)));
      if (padding > 0) help.push(m.sizePadding(L.ui.bytes(padding)));
    }
    if (p.data.length < p.origLen) help.push(m.sizeCut(L.ui.bytes(p.data.length)));
    return help.join(' ');
  };

  const fromA = p.fromA === true;
  const guide = L.flow.guide;
  return [
    { label: L.ui.colTime, value: L.ui.seconds((p.ts - t0).toFixed(3)), help: time() },
    side(L.ui.colSrc, p.src, p.srcPort, fromA),
    side(L.ui.colDst, p.dst, p.dstPort, !fromA),
    { label: L.ui.colKind, value: p.proto, help: (p.appLabel === 'PING' ? guide.PING : guide[p.proto]) ?? m.kindOther },
    { label: L.ui.colSize, value: L.ui.bytes(p.origLen), help: size() },
    { label: L.ui.colNo, value: p.no.toLocaleString(L.tag), help: m.order(p.no.toLocaleString(L.tag)) },
  ];
}
