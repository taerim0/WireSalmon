import type { Messages } from '../i18n/index.ts';
import { hex, ipv4, ipv6, mac, printable, u16, u32, utf8 } from './bytes.ts';
import type { RawPacket } from './reader.ts';
import { headerLines, REQUEST_LINE, STATUS_LINE } from './httpline.ts';
import type { Field, Packet, PacketInfo } from './types.ts';

const f = (label: string, value: string | number, help?: string, at?: [number, number]): Field => ({ label, value: String(value), help, at });
/** 계층의 시작에서 센 위치를 패킷 전체에서 센 위치로 바꾼다 */
const from =
  (start: number) =>
  (offset: number, length: number): [number, number] => [start + offset, start + offset + length];

/** 줄마다 줄바꿈을 뺀 바이트 위치 */
function lineSpans(d: Uint8Array, start: number, end: number): [number, number][] {
  const lines: [number, number][] = [];
  for (let i = start; i < end; ) {
    const newline = d.indexOf(10, i);
    const stop = newline < 0 || newline >= end ? end : newline;
    lines.push([i, stop > i && d[stop - 1] === 13 ? stop - 1 : stop]);
    i = stop + 1;
  }
  return lines;
}

/** 글자가 그대로 적힌 자리를 찾는다 */
function findText(d: Uint8Array, text: string, start: number, end: number): [number, number] | undefined {
  const bytes = new TextEncoder().encode(text);
  for (let i = start; i + bytes.length <= end; i++) if (bytes.every((b, j) => d[i + j] === b)) return [i, i + bytes.length];
  return undefined;
}

function need(d: Uint8Array, o: number, n: number) {
  if (o + n > d.length) throw new Error('truncated');
}

const pairKey = (kind: string, a: string, b: string) => `${kind}|${[a, b].sort().join('|')}`;

/** 지나온 라우터 수. 수명은 보통 64·128·255에서 시작하므로 가장 가까운 위쪽 값에서 뺀다. 짐작하기 어려우면 undefined */
function passedRouters(ttl: number): number | undefined {
  const passed = [64, 128, 255].find((start) => start >= ttl)! - ttl;
  return passed < 32 ? passed : undefined;
}

/** 주소의 종류. 설명은 언어별 사전(ip.addressHelp)에 있다. */
function addressKind(address: string): keyof Messages['ip']['addressHelp'] {
  if (address.includes(':')) {
    if (address === '::') return 'none';
    if (address === '::1') return 'self';
    if (/^ff/.test(address)) return 'group';
    if (/^fe[89ab]/.test(address)) return 'selfMade';
    return /^f[cd]/.test(address) ? 'private6' : 'public';
  }
  const [a, b] = address.split('.').map(Number);
  if (address === '0.0.0.0') return 'none';
  if (address === '255.255.255.255') return 'everyone';
  if (a >= 224 && a < 240) return 'group';
  if (a === 127) return 'self';
  if (a === 169 && b === 254) return 'selfMade';
  if (a === 100 && b >= 64 && b < 128) return 'carrier';
  return a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b < 32) ? 'private' : 'public';
}

/** 주소창에 입력하기보다 페이지가 불러오는 파일의 경로 */
const PAGE_FILE = /\.(png|jpe?g|gif|svg|webp|ico|css|m?js|woff2?|ttf)(\?|$)/i;

/** 설명에 보여 줄 전체 주소. 만들 수 없거나 너무 길면 undefined */
function requestUrl(host: string | undefined, path: string): string | undefined {
  const url = /^http:\/\//i.test(path) ? path : host && path.startsWith('/') ? `http://${host}${path}` : undefined;
  return url && url.length <= 80 ? url : undefined;
}

/** 잘 알려진 포트의 프로토콜 이름. 하는 일 설명은 언어별 사전(ports)에 있다. */
export const KNOWN_PORTS: Record<number, string> = {
  20: 'FTP',
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  67: 'DHCP',
  68: 'DHCP',
  80: 'HTTP',
  110: 'POP3',
  123: 'NTP',
  137: 'NBNS',
  138: 'NetBIOS',
  143: 'IMAP',
  443: 'HTTPS',
  445: 'SMB',
  587: 'SMTP',
  993: 'IMAPS',
  1900: 'SSDP',
  3306: 'MySQL',
  3389: 'RDP',
  5353: 'mDNS',
  5355: 'LLMNR',
  5432: 'PostgreSQL',
  6379: 'Redis',
  8080: 'HTTP',
};

/** 평범한 핑은 수명을 64 이상으로 보낸다. 이보다 짧으면 경로를 추적하는 중이라고 본다. */
const TRACE_TTL = 30;

const ETHER_NAMES: Record<number, string> = { 0x0800: 'IPv4', 0x86dd: 'IPv6', 0x0806: 'ARP', 0x8100: 'VLAN', 0x88cc: 'LLDP' };
const IP_PROTO: Record<number, string> = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP (IPsec)', 58: 'ICMPv6' };
export const TCP_FLAGS: [number, string][] = [
  [0x02, 'SYN'],
  [0x10, 'ACK'],
  [0x08, 'PSH'],
  [0x01, 'FIN'],
  [0x04, 'RST'],
  [0x20, 'URG'],
];
const DNS_TYPES: Record<number, string> = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS', 255: 'ANY' };
const DHCP_TYPES: Record<number, string> = { 1: 'Discover', 2: 'Offer', 3: 'Request', 4: 'Decline', 5: 'ACK', 6: 'NAK', 7: 'Release', 8: 'Inform' };
const TLS_HANDSHAKE: Record<number, string> = {
  1: 'Client Hello',
  2: 'Server Hello',
  4: 'New Session Ticket',
  8: 'Encrypted Extensions',
  11: 'Certificate',
  12: 'Server Key Exchange',
  13: 'Certificate Request',
  14: 'Server Hello Done',
  15: 'Certificate Verify',
  16: 'Client Key Exchange',
  20: 'Finished',
};
const TLS_RECORDS: Record<number, string> = { 20: 'Change Cipher Spec', 21: 'Alert', 23: 'Application Data' };
const TLS_VERSIONS: Record<number, string> = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };

function tlsServerName(d: Uint8Array, o: number, end: number): string | undefined {
  // Client Hello 본문: 버전(2) 난수(32) 세션ID 암호목록 압축목록 확장목록
  let q = o + 4 + 2 + 32;
  q += 1 + d[q];
  q += 2 + u16(d, q);
  q += 1 + d[q];
  const extEnd = Math.min(end, q + 2 + u16(d, q));
  q += 2;
  while (q + 4 <= extEnd) {
    const type = u16(d, q);
    const len = u16(d, q + 2);
    if (type === 0) {
      const nameLen = u16(d, q + 7);
      if (q + 9 + nameLen <= end) return utf8(d.subarray(q + 9, q + 9 + nameLen));
      return undefined;
    }
    q += 4 + len;
  }
  return undefined;
}

/** 주어진 언어로 패킷을 설명하는 해석기를 만든다 */
export function createDissector(L: Messages) {
  const portText = (port: number) => (KNOWN_PORTS[port] ? `${port} (${KNOWN_PORTS[port]} · ${L.ports[port]})` : String(port));
  const portHelp = (port: number) => (KNOWN_PORTS[port] ? L.packet.portKnownHelp(port, KNOWN_PORTS[port]) : L.packet.portOtherHelp);
  /** 쪼개진 패킷의 첫 조각이 어느 대화였는지 기억해 두었다가 뒷조각을 같은 대화에 넣는다 */
  const fragments = new Map<string, Pick<Packet, 'flowKey' | 'proto' | 'appLabel' | 'srcPort' | 'dstPort'>>();
  /** 지금 해석 중인 IP 패킷의 남은 수명 */
  let ttl = 0;
  const ipProto = (n: number) => (n === 41 ? L.ip.tunnel6 : (IP_PROTO[n] ?? L.ip.protoN(n)));

  function dissect(raw: RawPacket, no: number): Packet {
    const p: Packet = {
      no,
      ts: raw.ts,
      origLen: raw.origLen,
      data: raw.data,
      layers: [],
      src: '?',
      dst: '?',
      proto: L.packet.unknownProto,
      summary: L.packet.unparsable,
      flowKey: `unknown|${raw.linkType}`,
    };
    const d = raw.data;
    try {
      switch (raw.linkType) {
        case 1:
          ethernet(p, d, 0);
          break;
        case 101:
        case 228:
        case 229:
          network(p, d, 0, d[0] >> 4 === 6 ? 0x86dd : 0x0800);
          break;
        case 0: {
          // 루프백: 앞 4바이트가 주소 체계 번호
          need(d, 0, 4);
          const family = d[0] || d[3];
          network(p, d, 4, family === 2 ? 0x0800 : 0x86dd);
          break;
        }
        case 113:
          need(d, 0, 16);
          network(p, d, 16, u16(d, 14));
          break;
        case 276:
          need(d, 0, 20);
          network(p, d, 20, u16(d, 0));
          break;
        default:
          p.summary = L.packet.unsupportedLink(raw.linkType);
      }
    } catch {
      p.truncated = true;
      if (p.layers.length === 0) p.summary = L.packet.truncated;
    }
    return p;
  }

  function network(p: Packet, d: Uint8Array, o: number, etherType: number) {
    if (etherType === 0x0800) ip4(p, d, o);
    else if (etherType === 0x86dd) ip6(p, d, o);
    else if (etherType === 0x0806) arp(p, d, o);
  }

  function ethernet(p: Packet, d: Uint8Array, o: number) {
    const m = L.eth;
    need(d, o, 14);
    const dst = mac(d, o);
    const src = mac(d, o + 6);
    let type = u16(d, o + 12);
    let off = o + 14;
    let vlan: number | undefined;
    while (type === 0x8100 || type === 0x88a8) {
      need(d, off, 4);
      vlan = u16(d, off) & 0xfff;
      type = u16(d, off + 2);
      off += 4;
    }
    const typeName = type < 1536 ? m.llc : type === 0x888e ? m.eapol : (ETHER_NAMES[type] ?? `0x${hex(type, 4)}`);
    p.src = src;
    p.dst = dst;
    p.proto = m.name;
    p.summary = m.summary(typeName);
    p.flowKey = `${pairKey('l2', src, dst)}|${type}`;
    p.layers.push({
      id: 'eth',
      brief: `${src} → ${dst}`,
      name: m.name,
      osi: m.osi,
      role: m.role,
      start: o,
      end: off,
      fields: [
        f(m.dst, dst === 'ff:ff:ff:ff:ff:ff' ? m.toEveryone(dst) : dst, dst === 'ff:ff:ff:ff:ff:ff' ? m.dstAllHelp : d[o] & 1 ? m.dstGroupHelp : m.dstHelp, [o, o + 6]),
        f(m.src, src, m.srcHelp, [o + 6, o + 12]),
        ...(vlan === undefined ? [] : [f(m.vlan, vlan, m.vlanHelp, [off - 4, off - 2])]),
        f(m.type, typeName, m.typeHelp, [off - 2, off]),
      ],
    });
    network(p, d, off, type);
  }

  function arp(p: Packet, d: Uint8Array, o: number) {
    const m = L.arp;
    const at = from(o);
    need(d, o, 28);
    const op = u16(d, o + 6);
    const senderMac = mac(d, o + 8);
    const senderIp = ipv4(d, o + 14);
    const targetMac = mac(d, o + 18);
    const targetIp = ipv4(d, o + 24);
    p.src = senderIp;
    p.dst = targetIp;
    p.proto = 'ARP';
    p.appLabel = 'ARP';
    p.info = { arp: op === 1 ? 'request' : 'reply' };
    p.flowKey = pairKey('arp', senderIp, targetIp);
    if (senderIp === targetIp) p.summary = m.announce(senderIp);
    else if (senderIp === '0.0.0.0') p.summary = m.probe(targetIp);
    else if (op === 1) p.summary = m.ask(targetIp, senderIp);
    else p.summary = m.answer(senderIp, senderMac);
    p.layers.push({
      id: 'arp',
      brief: op === 1 ? m.request : m.reply,
      name: 'ARP',
      osi: m.osi,
      role: m.role,
      start: o,
      end: o + 28,
      fields: [
        f(m.kind, op === 1 ? m.request : m.reply, op === 1 ? m.requestHelp : m.replyHelp, at(6, 2)),
        f(m.senderIp, senderIp, m.senderIpHelp, at(14, 4)),
        f(m.senderMac, senderMac, m.senderMacHelp, at(8, 6)),
        // 답변에서 이 칸은 찾는 상대가 아니라 질문했던 장비다
        ...(op === 1
          ? [f(m.targetIp, targetIp, m.targetIpHelp, at(24, 4)), f(m.targetMac, m.unknownMac, m.targetMacHelp, at(18, 6))]
          : [f(m.receiverIp, targetIp, m.receiverIpHelp, at(24, 4)), f(m.receiverMac, targetMac, m.receiverMacHelp, at(18, 6))]),
      ],
    });
  }

  function ip4(p: Packet, d: Uint8Array, o: number) {
    const m = L.ip;
    const at = from(o);
    need(d, o, 20);
    const ihl = (d[o] & 15) * 4;
    const total = u16(d, o + 2);
    const flagsFrag = u16(d, o + 6);
    const proto = d[o + 9];
    const src = ipv4(d, o + 12);
    const dst = ipv4(d, o + 16);
    const end = total ? Math.min(d.length, o + total) : d.length;
    const fragOffset = (flagsFrag & 0x1fff) * 8;
    const moreFragments = (flagsFrag & 0x2000) !== 0;
    p.src = src;
    p.dst = dst;
    p.proto = 'IPv4';
    p.summary = m.summary4(ipProto(proto));
    p.flowKey = `${pairKey('ip', src, dst)}|${proto}`;
    p.layers.push({
      id: 'ipv4',
      brief: `${src} → ${dst} · TTL ${d[o + 8]}`,
      name: 'IPv4',
      osi: m.osi,
      role: m.role4,
      start: o,
      end: o + ihl,
      fields: [
        f(m.src, src, m.addressHelp[addressKind(src)], at(12, 4)),
        f(m.dst, dst, m.addressHelp[addressKind(dst)], at(16, 4)),
        f(m.ttl, d[o + 8], L.packet.ttlHelp(passedRouters(d[o + 8])), at(8, 1)),
        f(m.inner4, ipProto(proto), m.innerHelp, at(9, 1)),
        f(m.totalLength, L.packet.bytes(total), m.totalLengthHelp, at(2, 2)),
        f(m.fragment, fragOffset || moreFragments ? m.fragmentPiece(fragOffset, moreFragments) : flagsFrag & 0x4000 ? m.dontFragment : m.notFragmented, !fragOffset && !moreFragments && flagsFrag & 0x4000 ? m.dontFragmentHelp : m.fragmentHelp, at(6, 2)),
        f(m.id, u16(d, o + 4), m.idHelp, at(4, 2)),
      ],
    });
    ttl = d[o + 8];
    const fragmentKey = `${src}|${dst}|${u16(d, o + 4)}`;
    if (fragOffset > 0) {
      Object.assign(p, fragments.get(fragmentKey));
      dataLayer(p, d, o + ihl, end, m.fragmentRole);
      p.summary = m.fragmentPart(fragOffset, !moreFragments);
      return;
    }
    // 캡처가 패킷 앞부분만 저장했을 때를 위해, 헤더가 알려 주는 원래 끝 위치도 넘긴다
    transport(p, d, o + ihl, end, proto, total ? o + total : p.origLen);
    if (moreFragments) {
      if (fragments.size > 2000) fragments.clear();
      fragments.set(fragmentKey, { flowKey: p.flowKey, proto: p.proto, appLabel: p.appLabel, srcPort: p.srcPort, dstPort: p.dstPort });
      p.summary = m.firstFragment(p.summary);
    }
  }

  function ip6(p: Packet, d: Uint8Array, o: number) {
    const m = L.ip;
    const at = from(o);
    need(d, o, 40);
    const payloadLen = u16(d, o + 4);
    let next = d[o + 6];
    const src = ipv6(d, o + 8);
    const dst = ipv6(d, o + 24);
    const end = payloadLen ? Math.min(d.length, o + 40 + payloadLen) : d.length;
    let off = o + 40;
    let laterFragment = false;
    // 확장 헤더 건너뛰기
    while (next === 0 || next === 43 || next === 60 || next === 44) {
      need(d, off, 8);
      const len = next === 44 ? 8 : (d[off + 1] + 1) * 8;
      if (next === 44 && u16(d, off + 2) & 0xfff8) laterFragment = true;
      next = d[off];
      off += len;
    }
    p.src = src;
    p.dst = dst;
    p.proto = 'IPv6';
    p.summary = m.summary6(ipProto(next));
    p.flowKey = `${pairKey('ip', src, dst)}|${next}`;
    p.layers.push({
      id: 'ipv6',
      brief: `${src} → ${dst}`,
      name: 'IPv6',
      osi: m.osi,
      role: m.role6,
      start: o,
      end: off,
      fields: [
        f(m.src, src, m.addressHelp[addressKind(src)], at(8, 16)),
        f(m.dst, dst, m.addressHelp[addressKind(dst)], at(24, 16)),
        f(m.hopLimit, d[o + 7], L.packet.ttlHelp(passedRouters(d[o + 7])), at(7, 1)),
        // 확장 헤더가 끼어 있으면 마지막 확장 헤더에 적혀 있어 자리를 표시하지 않는다
        f(m.inner6, ipProto(next), m.innerHelp, off === o + 40 ? at(6, 1) : undefined),
        f(m.payloadLength, L.packet.bytes(payloadLen), m.payloadLengthHelp, at(4, 2)),
      ],
    });
    if (laterFragment) {
      p.summary = m.laterFragment;
      return;
    }
    transport(p, d, off, end, next, payloadLen ? o + 40 + payloadLen : p.origLen);
  }

  function transport(p: Packet, d: Uint8Array, o: number, end: number, proto: number, wireEnd: number) {
    if (proto === 6) tcp(p, d, o, end, wireEnd);
    else if (proto === 17) udp(p, d, o, end);
    else if (proto === 1) icmp(p, d, o, end, false);
    else if (proto === 58) icmp(p, d, o, end, true);
  }

  function icmp(p: Packet, d: Uint8Array, o: number, end: number, v6: boolean) {
    const m = L.icmp;
    const at = from(o);
    need(d, o, 8);
    const type = d[o];
    const isEcho = v6 ? type === 128 || type === 129 : type === 0 || type === 8;
    const meaning = (v6 ? m.v6 : m.v4)[type] ?? m.typeN(type);
    p.proto = v6 ? 'ICMPv6' : 'ICMP';
    p.appLabel = isEcho ? 'PING' : p.proto;
    p.info = { icmp: { type, code: d[o + 1], v6, ...(isEcho ? { echo: type === 8 || type === 128 ? 'request' : 'reply', seq: u16(d, o + 6) } : {}) } };
    p.summary = !v6 && type === 8 && ttl <= TRACE_TTL ? m.shortLived(meaning, ttl) : meaning;
    p.flowKey = pairKey(v6 ? 'icmp6' : 'icmp', p.src, p.dst);
    // 오류 알림은 문제가 된 원래 패킷의 앞부분을 담고 있다. 그것을 읽어 원래 대화에 넣는다.
    let about: string | undefined;
    const inner = o + 8;
    if (!v6 && (type === 3 || type === 11 || type === 12) && inner + 28 <= end) {
      const innerSrc = ipv4(d, inner + 12);
      const innerDst = ipv4(d, inner + 16);
      const innerProto = d[inner + 9];
      const t = inner + (d[inner] & 15) * 4;
      if (t + 8 <= end && (innerProto === 1 || innerProto === 6 || innerProto === 17)) {
        about = `${innerSrc} → ${innerDst}`;
        if (innerProto === 1) {
          p.flowKey = pairKey('icmp', innerSrc, innerDst);
          p.appLabel = 'PING';
          p.info.icmp!.aboutSeq = u16(d, t + 6);
        } else {
          p.flowKey = pairKey(innerProto === 6 ? 'tcp' : 'udp', `${innerSrc}#${u16(d, t)}`, `${innerDst}#${u16(d, t + 2)}`);
          p.appLabel = undefined;
        }
        p.summary = m.noticeFrom(p.src, meaning);
      }
    }
    p.layers.push({
      id: 'icmp',
      brief: meaning,
      name: p.proto,
      osi: m.osi,
      role: m.role,
      start: o,
      end,
      fields: [
        f(m.type, `${type} — ${meaning}`, m.typeHelp, at(0, 1)),
        f(m.code, d[o + 1], m.codeHelp, at(1, 1)),
        ...(isEcho ? [f(m.id, u16(d, o + 4), m.idHelp, at(4, 2)), f(m.seq, u16(d, o + 6), m.seqHelp, at(6, 2))] : []),
        ...(about ? [f(m.about, about, m.aboutHelp, [inner, end])] : []),
      ],
    });
  }

  function tcp(p: Packet, d: Uint8Array, o: number, end: number, wireEnd: number) {
    const m = L.tcp;
    const at = from(o);
    need(d, o, 20);
    const sp = u16(d, o);
    const dp = u16(d, o + 2);
    const seq = u32(d, o + 4);
    const ack = u32(d, o + 8);
    const headerLen = Math.max((d[o + 12] >> 4) * 4, 20);
    const headerEnd = Math.min(o + headerLen, end);
    const flags = d[o + 13];
    const payload = d.subarray(headerEnd, end);
    const sentLen = Math.max(wireEnd - (o + headerLen), payload.length);
    const flagNames = TCP_FLAGS.filter(([bit]) => flags & bit).map(([, name]) => name);
    p.srcPort = sp;
    p.dstPort = dp;
    p.proto = 'TCP';
    p.tcp = { seq, ack, flags, payloadLen: sentLen, captured: payload.length, payloadStart: headerEnd, window: u16(d, o + 14) };
    p.flowKey = pairKey('tcp', `${p.src}#${sp}`, `${p.dst}#${dp}`);
    p.summary = sentLen ? L.data.sent(sentLen) : m.control(flagNames.join(', '));
    p.layers.push({
      id: 'tcp',
      brief: `${sp} → ${dp}${flagNames.length ? ` · ${flagNames.join('+')}` : ''}`,
      name: 'TCP',
      osi: m.osi,
      role: m.role,
      start: o,
      end: headerEnd,
      fields: [
        f(m.srcPort, portText(sp), portHelp(sp), at(0, 2)),
        f(m.dstPort, portText(dp), portHelp(dp), at(2, 2)),
        f(m.flags, flagNames.join(' + ') || L.packet.none, flagNames.map((name) => m.flagHelp[name]).filter(Boolean).join(' ') || m.flagsHelp, at(13, 1)),
        f(m.seq, seq, m.seqHelp, at(4, 4)),
        f(m.ack, flags & 0x10 ? ack : L.packet.none, flags & 0x10 ? m.ackHelp(ack) : m.noAckHelp, at(8, 4)),
        f(m.window, u16(d, o + 14), m.windowHelp, at(14, 2)),
        f(m.payload, L.packet.bytes(sentLen), sentLen ? m.payloadHelp : m.noPayloadHelp, payload.length ? [headerEnd, end] : undefined),
      ],
    });
    if (payload.length === 0) {
      if (sentLen > 0) labelByPort(p, sentLen);
      return;
    }
    // TCP로 보내는 DNS는 메시지 앞에 2바이트 길이가 붙는다. 한 패킷에 온전히 담긴 것만 해석한다.
    if ((sp === 53 || dp === 53) && payload.length >= 14 && u16(d, headerEnd) >= 12 && u16(d, headerEnd) <= payload.length - 2) {
      dns(p, d, headerEnd + 2, end, 'DNS');
      return;
    }
    if (http(p, d, headerEnd, end) || tls(p, d, headerEnd, end, sp === 443 || dp === 443)) return;
    dataLayer(p, d, headerEnd, end);
  }

  function udp(p: Packet, d: Uint8Array, o: number, end: number) {
    const m = L.udp;
    const at = from(o);
    need(d, o, 8);
    const sp = u16(d, o);
    const dp = u16(d, o + 2);
    const bodyStart = o + 8;
    p.srcPort = sp;
    p.dstPort = dp;
    p.proto = 'UDP';
    p.flowKey = pairKey('udp', `${p.src}#${sp}`, `${p.dst}#${dp}`);
    const sentLen = Math.max(u16(d, o + 4) - 8, end - bodyStart, 0);
    p.summary = L.data.sent(sentLen);
    p.layers.push({
      id: 'udp',
      brief: `${sp} → ${dp}`,
      name: 'UDP',
      osi: m.osi,
      role: m.role,
      start: o,
      end: bodyStart,
      fields: [f(m.srcPort, portText(sp), portHelp(sp), at(0, 2)), f(m.dstPort, portText(dp), portHelp(dp), at(2, 2)), f(m.length, L.packet.bytes(u16(d, o + 4)), m.lengthHelp, at(4, 2))],
    });
    if (end <= bodyStart) {
      if (sentLen > 0) labelByPort(p, sentLen);
      return;
    }
    const has = (port: number) => sp === port || dp === port;
    if (has(53)) dns(p, d, bodyStart, end, 'DNS');
    else if (has(5353)) dns(p, d, bodyStart, end, 'mDNS');
    else if (has(5355)) dns(p, d, bodyStart, end, 'LLMNR');
    else if (has(67) || has(68)) dhcp(p, d, bodyStart, end);
    else if (has(443) && d[bodyStart] & 0x40) {
      // QUIC 패킷은 첫 바이트의 0x40 비트가 항상 켜져 있다
      p.proto = 'QUIC';
      p.appLabel = 'QUIC';
      p.summary = L.data.sentQuic(end - bodyStart);
      dataLayer(p, d, bodyStart, end, L.data.roleQuic);
    } else dataLayer(p, d, bodyStart, end);
  }

  /** 내용이 캡처에 없을 때: 포트 번호로 종류만 짐작한다. DHCP는 방향을 내용에서 읽어야 해서 뺀다. */
  function labelByPort(p: Packet, length: number) {
    const port = [p.dstPort, p.srcPort].find((x) => x !== undefined && x in KNOWN_PORTS);
    if (port === undefined || port === 67 || port === 68) return;
    p.appLabel = p.proto === 'UDP' && port === 443 ? 'QUIC' : KNOWN_PORTS[port];
    p.summary = L.data.sentKnown(L.ports[port], length, p.appLabel);
  }

  function dataLayer(p: Packet, d: Uint8Array, o: number, end: number, role?: string) {
    const m = L.data;
    const port = [p.dstPort, p.srcPort].find((x) => x !== undefined && x in KNOWN_PORTS);
    const known = port === undefined ? undefined : KNOWN_PORTS[port];
    if (known && port !== undefined && !p.appLabel) {
      p.appLabel = known;
      p.summary = m.sentKnown(L.ports[port], end - o, known);
    }
    p.layers.push({
      id: 'data',
      brief: L.packet.bytes(end - o),
      name: p.appLabel ?? m.name,
      osi: m.osi,
      role: role ?? (known && port !== undefined ? m.roleKnown(known, L.ports[port]) : m.roleUnknown),
      start: o,
      end,
      fields: [f(m.length, L.packet.bytes(end - o), m.lengthHelp, [o, end]), f(m.preview, printable(d.subarray(o, end)), m.previewHelp, [o, end])],
    });
  }

  const dnsType = (t: number) => (DNS_TYPES[t] ? `${DNS_TYPES[t]} (${L.dns.types[t]})` : L.dns.typeN(t));

  function dnsName(d: Uint8Array, start: number, base: number, end: number): [string, number] {
    const parts: string[] = [];
    let o = start;
    let after = -1;
    for (let hops = 0; ; ) {
      if (o >= end) throw new Error('truncated');
      const len = d[o];
      if (len === 0) {
        o++;
        break;
      }
      if ((len & 0xc0) === 0xc0) {
        // 압축: 앞에 나온 이름을 가리키는 포인터
        if (after < 0) after = o + 2;
        o = base + (((len & 0x3f) << 8) | d[o + 1]);
        if (++hops > 20) throw new Error('loop');
        continue;
      }
      parts.push(utf8(d.subarray(o + 1, o + 1 + len)));
      o += 1 + len;
    }
    return [parts.join('.') || L.dns.root, after < 0 ? o : after];
  }

  function dns(p: Packet, d: Uint8Array, o: number, end: number, label: string) {
    const m = L.dns;
    need(d, o, 12);
    const flags = u16(d, o + 2);
    const response = (flags & 0x8000) !== 0;
    const rcode = flags & 15;
    const qd = u16(d, o + 4);
    const an = u16(d, o + 6);
    const fields: Field[] = [f(m.kind, response ? m.response : m.query, response ? m.responseKindHelp : m.queryKindHelp, [o + 2, o + 4]), f(m.id, `0x${hex(u16(d, o), 4)}`, m.idHelp, [o, o + 2])];
    p.proto = label;
    p.appLabel = label;
    p.info = { dns: { response, rcode, answers: an } };
    let off = o + 12;
    let qname = '';
    let qtype = 1;
    const answers: string[] = [];
    /** 주소가 아닌 첫 답: [종류, 값] */
    let otherAnswer: [number, string] | undefined;
    try {
      for (let i = 0; i < qd; i++) {
        const [name, next] = dnsName(d, off, o, end);
        const type = u16(d, next);
        const asked: [number, number] = [off, next + 4];
        off = next + 4;
        if (i === 0) {
          qname = name;
          qtype = type;
        }
        fields.push(f(m.query, m.questionValue(name, dnsType(type)), name && (type === 1 || type === 28) ? m.addressQuestionHelp(name) : m.questionHelp, asked));
      }
      for (let i = 0; i < an; i++) {
        const [name, next] = dnsName(d, off, o, end);
        need(d, next, 10);
        const type = u16(d, next);
        const ttl = u32(d, next + 4);
        const rdLen = u16(d, next + 8);
        const rd = next + 10;
        need(d, rd, rdLen);
        let value: string;
        if (type === 1 && rdLen === 4) value = ipv4(d, rd);
        else if (type === 28 && rdLen === 16) value = ipv6(d, rd);
        else if (type === 5 || type === 12 || type === 2) value = dnsName(d, rd, o, end)[0];
        else if (type === 15 && rdLen > 2) value = `${u16(d, rd)} ${dnsName(d, rd + 2, o, end)[0]}`;
        else value = `(${L.packet.bytes(rdLen)})`;
        if (type !== 1 && type !== 28) otherAnswer ??= [type, value];
        if (type === 1 || type === 28) {
          answers.push(value);
          (p.names ??= []).push([value, qname || name]);
        }
        fields.push(f(m.response, m.answerValue(name, value, DNS_TYPES[type] ?? String(type), ttl), m.answerHelp(ttl), [off, rd + rdLen]));
        off = rd + rdLen;
      }
    } catch {
      p.truncated = true;
    }
    if (response && rcode) fields.push(f(m.result, rcode === 3 ? m.nxdomain : m.errorCode(rcode), rcode === 3 ? m.nxdomainHelp : m.errorHelp, [o + 3, o + 4]));
    p.host = qname || undefined;
    if (!response) p.summary = m.ask(qname, m.types[qtype] ?? m.info);
    else if (rcode === 3) p.summary = m.noSuchName(qname);
    else if (answers.length) p.summary = m.resolved(qname, answers[0], answers.length - 1);
    else if (an === 0) p.summary = m.noData(qname);
    else if (otherAnswer) p.summary = m.answerIs(qname, m.types[otherAnswer[0]] ?? m.info, otherAnswer[1], an - 1);
    else p.summary = m.answered(qname, an);
    p.layers.push({ id: 'dns', brief: `${response ? m.response : m.query}${qname ? `: ${qname}` : ''}`, name: label, osi: m.osi, role: label === 'DNS' ? m.role : m.roleLocal, start: o, end, fields });
  }

  function dhcp(p: Packet, d: Uint8Array, o: number, end: number) {
    const m = L.dhcp;
    const at = from(o);
    need(d, o, 240);
    const op = d[o];
    const xid = u32(d, o + 4);
    const yourIp = ipv4(d, o + 16);
    let type = 0;
    let typeAt: [number, number] | undefined;
    const extra: Field[] = [];
    for (let i = o + 240; i + 1 < end; ) {
      const code = d[i];
      if (code === 255) break;
      if (code === 0) {
        i++;
        continue;
      }
      const len = d[i + 1];
      const v = i + 2;
      if (v + len > end) break;
      const option: [number, number] = [i, v + len];
      if (code === 53) {
        type = d[v];
        typeAt = option;
      }
      else if (code === 50) extra.push(f(m.wanted, ipv4(d, v), m.wantedHelp, option));
      else if (code === 1) extra.push(f(m.mask, ipv4(d, v), m.maskHelp(ipv4(d, v) === '255.255.255.0'), option));
      else if (code === 3) extra.push(f(m.router, ipv4(d, v), m.routerHelp, option));
      else if (code === 6) extra.push(f(m.dnsServer, ipv4(d, v), m.dnsServerHelp, option));
      else if (code === 51) extra.push(f(m.lease, m.leaseValue(u32(d, v)), m.leaseHelp(u32(d, v) !== 0xffffffff && u32(d, v) % 3600 === 0 ? u32(d, v) / 3600 : undefined), option));
      else if (code === 12) extra.push(f(m.hostname, utf8(d.subarray(v, v + len)), m.hostnameHelp, option));
      i = v + len;
    }
    const name = DHCP_TYPES[type] ?? '?';
    const meaning = m.types[type] ?? m.generic;
    p.proto = 'DHCP';
    p.appLabel = 'DHCP';
    p.fromClient = op === 1;
    p.info = { dhcp: type };
    p.flowKey = `dhcp|${xid}`;
    p.summary = type === 2 || type === 5 ? `${meaning} — ${yourIp} (${name})` : `${meaning} (${name})`;
    p.layers.push({
      id: 'dhcp',
      brief: name,
      name: 'DHCP',
      osi: m.osi,
      role: m.role,
      start: o,
      end,
      fields: [
        f(m.message, `${name} — ${meaning}`, m.messageHelp, typeAt),
        f(m.xid, `0x${hex(xid, 8)}`, m.xidHelp, at(4, 4)),
        f(m.mac, mac(d, o + 28), m.macHelp, at(28, 6)),
        ...(yourIp === '0.0.0.0' ? [] : [f(m.assigned, yourIp, m.assignedHelp, at(16, 4))]),
        ...extra,
      ],
    });
  }

  function http(p: Packet, d: Uint8Array, o: number, end: number): boolean {
    const m = L.http;
    // 첫 글자가 대문자 알파벳이 아니면 HTTP일 수 없다
    if (d[o] < 65 || d[o] > 90) return false;
    const text = utf8(d.subarray(o, Math.min(end, o + 8192)));
    const lineEnd = text.search(/\r?\n/);
    if (lineEnd < 0) return false;
    const startLine = text.slice(0, lineEnd);
    const req = REQUEST_LINE.exec(startLine);
    const res = req ? null : STATUS_LINE.exec(startLine);
    if (!req && !res) return false;
    const headEnd = text.search(/\r?\n\r?\n/);
    const headers = headerLines((headEnd < 0 ? text : text.slice(0, headEnd)).split(/\r?\n/).slice(1));
    const lines = lineSpans(d, o, end);
    const blank = lines.findIndex(([a, b]) => a === b);
    const headerSpans = lines.slice(1, blank < 0 ? undefined : blank).filter(([a, b]) => d.subarray(a, b).indexOf(58) > 0);
    const fields: Field[] = [];
    p.proto = 'HTTP';
    p.appLabel = 'HTTP';
    if (req) {
      const [, method, path] = req;
      const what = m.methods[method] ?? method;
      p.host = headers.find(([k]) => k.toLowerCase() === 'host')?.[1];
      p.info = { http: { method, path } };
      const url = requestUrl(p.host, path);
      p.summary = m.request(method, path.length > 60 ? `${path.slice(0, 60)}…` : path, what, path === '/');
      fields.push(f(m.method, `${method} — ${what}`, method === 'GET' ? (PAGE_FILE.test(path) ? m.getFileHelp : m.getHelp(url)) : (m.methodHelp[method] ?? m.otherMethodHelp), [o, o + method.length]));
      fields.push(f(m.path, path, path === '/' ? m.rootHelp : m.pathHelp(url), [o + method.length + 1, o + method.length + 1 + path.length]));
    } else if (res) {
      const [, status, reason] = res;
      const meaning = m.status[status] ?? m.statusClass(status[0]);
      p.info = { http: { status: Number(status), reason } };
      p.summary = `${status} ${reason} — ${meaning}`;
      fields.push(f(m.statusLabel, `${status} ${reason} — ${meaning}`, m.statusHelp[status[0]], [o + 9, lines[0][1]]));
    }
    // 헤더 이름은 캡처에서 온 값이라 __proto__일 수도 있다. 사전에 직접 적어 둔 이름만 찾는다.
    const headerHelp = (name: string) => (Object.hasOwn(m.headerHelp, name) ? m.headerHelp[name] : m.otherHeaderHelp);
    for (const [i, [k, v]] of headers.entries()) fields.push(f(k, v.length > 200 ? `${v.slice(0, 200)}…` : v, headerHelp(k.toLowerCase()), headerSpans[i]));
    if (headEnd >= 0) {
      const body = text.slice(headEnd).replace(/^\s+/, '');
      if (body) fields.push(f(m.body, body.length > 300 ? `${body.slice(0, 300)}…` : body, m.bodyHelp, blank < 0 ? undefined : [Math.min(lines[blank][1] + (d[lines[blank][1]] === 13 ? 2 : 1), end), end]));
    }
    p.layers.push({ id: 'http', brief: startLine.slice(0, 80), name: 'HTTP', osi: m.osi, role: m.role, start: o, end, fields });
    return true;
  }

  function tls(p: Packet, d: Uint8Array, o: number, end: number, web: boolean): boolean {
    const m = L.tls;
    const isRecord = (i: number) => i + 5 <= end && d[i] >= 20 && d[i] <= 23 && d[i + 1] === 3 && d[i + 2] <= 4;
    if (!isRecord(o)) return false;
    /** [프로토콜 용어, 쉬운 설명, 바이트 위치] */
    const messages: [string, string, [number, number]][] = [];
    let sni: string | undefined;
    // Change Cipher Spec 뒤의 핸드셰이크 메시지는 암호화되어 있어 종류를 읽을 수 없다
    let encrypted = false;
    const info: PacketInfo = {};
    let i = o;
    while (isRecord(i) && messages.length < 8) {
      const type = d[i];
      const len = u16(d, i + 3);
      const record: [number, number] = [i, Math.min(i + 5 + len, end)];
      if (type === 22) {
        const kind = d[i + 5];
        const bodyLen = (d[i + 6] << 16) | u16(d, i + 7);
        if (!encrypted && TLS_HANDSHAKE[kind] && bodyLen + 4 <= len) {
          messages.push([TLS_HANDSHAKE[kind], m.handshake[kind], [i + 5, Math.min(i + 9 + bodyLen, end)]]);
          if (kind === 1) sni = tlsServerName(d, i + 5, Math.min(end, i + 5 + len));
          if (kind === 1 || kind === 2) info.tlsHello ??= kind === 1 ? 'client' : 'server';
        } else messages.push(['Handshake', m.encryptedHandshake, record]);
      } else {
        // 암호화되기 전의 경고는 2바이트(심각도, 사유)라서 읽을 수 있다
        if (type === 20) encrypted = true;
        if (type === 21 && len === 2 && i + 7 <= end) info.tlsAlert = { fatal: d[i + 5] === 2, code: d[i + 6] };
        messages.push([TLS_RECORDS[type], m.records[type], record]);
      }
      i += 5 + len;
    }
    p.proto = 'TLS';
    p.appLabel = web ? 'HTTPS' : 'TLS';
    p.host = sni;
    p.info = info;
    p.summary = messages
      .slice(0, 3)
      .map(([name, meaning]) => (name === 'Application Data' ? meaning : `${meaning} (${name})`))
      .join(' + ');
    if (sni) p.summary += m.goingTo(sni);
    p.layers.push({
      id: 'tls',
      brief: messages.map(([name]) => name).join(' + '),
      name: 'TLS',
      osi: m.osi,
      role: m.role,
      start: o,
      end,
      fields: [
        f(m.version, TLS_VERSIONS[u16(d, o + 1)] ?? '?', m.versionHelp, [o + 1, o + 3]),
        ...messages.map(([name, meaning, at]) => f(m.message, `${name} — ${meaning}`, m.messageHelp[name] ?? m.otherMessageHelp, at)),
        ...(sni ? [f(m.sni, sni, m.sniHelp, findText(d, sni, o, end))] : []),
      ],
    });
    return true;
  }

  return dissect;
}
