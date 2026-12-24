import { useRef, useState } from 'react';
import { headerHelp, headerLines, requestFields, STATUS_LINE, statusField } from '../core/httpline.ts';
import { httpConversation, type HttpMessage } from '../core/stream.ts';
import type { Field, Flow } from '../core/types.ts';
import type { Messages } from '../i18n/index.ts';
import { useMessages } from './locale.ts';
import { turnPage, useLeaving } from './motion.ts';

const TEXT_LIMIT = 8192;

/** 글자로 보여 줄 수 있는 본문인지: 종류가 글자라고 밝혔거나, 앞부분이 대부분 읽을 수 있는 글자일 때 */
function isText(msg: HttpMessage): boolean {
  if (/text|json|xml|javascript|html|urlencoded/i.test(msg.contentType ?? '')) return true;
  const head = msg.body.subarray(0, 512);
  let readable = 0;
  for (const b of head) if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 0x80) readable++;
  return head.length > 0 && readable / head.length > 0.95;
}

/** 본문을 글자로 바꾼다. 서버가 밝힌 문자 집합(예: euc-kr)을 따르고, 모르는 것이면 UTF-8로 읽는다. */
function decodeBody(msg: HttpMessage, bytes: Uint8Array): string {
  const charset = /charset=["']?([\w-]+)/i.exec(msg.contentType ?? '')?.[1];
  try {
    return new TextDecoder(charset ?? 'utf-8').decode(bytes);
  } catch {
    return new TextDecoder().decode(bytes);
  }
}

/** 본문이 온전한지, 어떻게 끝을 알렸는지 */
function stateNote(msg: HttpMessage, m: Messages['msg']): { text: string; warn: boolean } | null {
  if (msg.state === 'cut') {
    if (msg.declared === undefined) return { text: m.chunkedCut, warn: true };
    const say = { gap: m.cutGap, short: m.cutShort, limit: m.cutLimit, end: m.cutEnd }[msg.cutBy ?? 'end'];
    return { text: say(msg.body.length, msg.declared), warn: true };
  }
  if (msg.state === 'until-close') return msg.cutBy ? { text: m.untilCloseCut, warn: true } : { text: m.untilClose, warn: false };
  if (msg.chunked) return { text: m.chunked, warn: false };
  if (msg.declared !== undefined && msg.body.length) return { text: m.lengthMatches(msg.declared), warn: false };
  return null;
}

type Tone = 'request' | 'response';

/** 원문의 한 줄(본문은 통째로 하나)과 그 설명 */
interface Line {
  part: string;
  /** 그대로 보여 줄 글자. 보여 줄 수 없는 본문이면 null */
  text: string | null;
  packets: number[];
  tone: Tone;
  /** 어느 메시지의 어느 부분인지. 부분 이름이 곧 제목이면 메시지만 적는다. */
  where: string;
  title: string;
  help: string[];
  warn?: string;
  fields: Field[];
}

function linesOf(msg: HttpMessage, who: string, L: Messages): Line[] {
  const m = L.msg;
  const line = (part: string, text: string | null, packets: number[], rest: Partial<Line>): Line => ({
    part,
    text,
    packets,
    tone: msg.kind,
    where: rest.title ? m.partOf(who, part) : who,
    title: part,
    help: [],
    fields: [],
    ...rest,
  });

  const host = msg.headers.find(([name]) => name.toLowerCase() === 'host')?.[1];
  const [start, ...rest] = msg.head;
  const [, status = '', reason = ''] = STATUS_LINE.exec(msg.startLine) ?? [];
  const lines = [
    msg.kind === 'request'
      ? line(m.start, start.text, start.packets, { title: `${msg.method} ${msg.path}`, help: [m.requestLineHelp], fields: requestFields(L.http, msg.method!, msg.path!, host) })
      : line(m.start, start.text, start.packets, { title: `${status} ${reason}`, help: [m.statusLineHelp], fields: [statusField(L.http, status, reason)] }),
  ];
  for (const { text, packets } of rest) {
    if (!text) {
      lines.push(line(m.blank, '', packets, { help: [msg.body.length ? m.blankHelp : m.blankNoBodyHelp] }));
      continue;
    }
    const [name, value] = headerLines([text])[0] ?? [text, ''];
    lines.push(line(m.header, text, packets, { title: name, fields: [{ label: m.value, value, help: headerHelp(L.http, name) }] }));
  }
  if (msg.body.length) {
    const encoded = msg.encoding && !/^identity$/i.test(msg.encoding);
    const text = !encoded && isText(msg) ? decodeBody(msg, msg.body.subarray(0, TEXT_LIMIT)) : null;
    const note = stateNote(msg, m);
    const help = [text !== null ? L.http.bodyHelp : encoded ? m.encoded(msg.encoding!) : m.binary];
    if (note && !note.warn) help.push(note.text);
    if (text !== null && msg.body.length > TEXT_LIMIT) help.push(m.clipped(TEXT_LIMIT, msg.body.length));
    lines.push(line(m.body, text, msg.bodyPackets, { help, warn: note?.warn ? note.text : undefined }));
  }
  return lines;
}

/** 이보다 많은 패킷에 나뉘어 왔으면 앞의 것만 단추로 보여 준다 */
const PACKET_LIMIT = 8;

/**
 * 암호화되지 않은 HTTP 대화를 원문 그대로 보여 주고, 고른 줄을 설명한다.
 * 헤더와 본문이 여러 패킷에 나뉘어 와도 하나로 이어서 읽고, 원래 패킷으로 돌아갈 수 있다.
 */
export function HttpMessages(props: { flow: Flow; selected: number | null; onSelect: (no: number) => void }) {
  const { flow, selected, onSelect } = props;
  const L = useMessages();
  const m = L.msg;
  const { exchanges, gap, clipped } = httpConversation(flow);
  // 보던 패킷이 있으면 그것이 실어 온 요청부터 보여 준다
  const [at, setAt] = useState(() =>
    Math.max(
      0,
      exchanges.findIndex((x) => [x.request, ...x.interim, x.response].some((msg) => selected !== null && msg && [...msg.headerPackets, ...msg.bodyPackets].includes(selected))),
    ),
  );
  const [lineNo, setLineNo] = useState(0);
  const root = useRef<HTMLDivElement>(null);

  const exchange = exchanges[at];
  const name = (msg: HttpMessage) => (msg.kind === 'request' ? m.request : msg.status !== undefined && msg.status < 200 ? m.interim : m.response);
  const messages = [exchange.request, ...exchange.interim, exchange.response].filter((msg) => msg !== undefined).map((msg) => ({ msg, lines: linesOf(msg, name(msg), L) }));
  const all = messages.flatMap(({ lines }) => lines);
  const current = Math.min(lineNo, all.length - 1);
  const [{ told, key }, leaving] = useLeaving({ told: all[current], key: `${at} ${current}` }, String(current), String(at));

  /** 이전 줄, 다음 줄로 갈 때는 고른 줄이 보이는 곳까지 따라간다 */
  const step = (to: number) => {
    setLineNo(to);
    root.current!.querySelector(`[data-line="${to}"]`)?.scrollIntoView({ block: 'nearest' });
  };

  let count = 0;
  const article = ({ msg, lines }: (typeof messages)[number], key: number) => {
    // 같은 패킷에 실려 온 줄끼리 묶는다
    const groups: { packets: number[]; lines: { line: Line; no: number }[] }[] = [];
    for (const line of lines) {
      const last = groups.at(-1);
      const item = { line, no: count++ };
      if (last && String(last.packets) === String(line.packets)) last.lines.push(item);
      else groups.push({ packets: line.packets, lines: [item] });
    }
    const note = stateNote(msg, m);
    return (
      <article key={key} className={`card msg ${msg.kind}`}>
        <h2>
          {name(msg)} <span className="muted">{m.facts(msg.headers.length, msg.body.length ? L.packet.bytes(msg.body.length) : null)}</span>
        </h2>
        {groups.map((group, i) => (
          <div key={i} className="msg-group">
            <p>
              {group.packets.slice(0, PACKET_LIMIT).map((no) => (
                <button key={no} className="text-btn" onClick={() => onSelect(no)}>
                  {m.packet(no)}
                </button>
              ))}
              {group.packets.length > PACKET_LIMIT && <span className="muted">{m.morePackets(group.packets.length - PACKET_LIMIT)}</span>}
            </p>
            {group.lines.map(({ line, no }, j) => {
              const part = line.part === group.lines[j - 1]?.line.part ? '' : line.part;
              // 본문은 글자를 긁어 복사할 수 있도록 단추 밖에 둔다
              return line.part === m.body ? (
                <div key={no} className="msg-line" data-line={no} data-on={no === current} onClick={() => setLineNo(no)}>
                  <button aria-pressed={no === current}>{part}</button>
                  {line.text === null ? <span>{line.help[0]}</span> : <pre className="mono">{line.text}</pre>}
                </div>
              ) : (
                <button key={no} className="msg-line" data-line={no} data-on={no === current} aria-pressed={no === current} onClick={() => setLineNo(no)}>
                  <span>{part}</span>
                  <span className="mono">{line.text}</span>
                </button>
              );
            })}
          </div>
        ))}
        {note?.warn && <p className="msg-warn">{note.text}</p>}
      </article>
    );
  };

  return (
    <div className="messages" ref={root}>
      {exchanges.length > 1 && (
        <div className="msg-pick" role="group" aria-label={m.pick}>
          {exchanges.map(({ request }, i) => (
            <button
              key={i}
              aria-pressed={i === at}
              onClick={() =>
                turnPage(() => {
                  setAt(i);
                  setLineNo(0);
                }, i === at)
              }
            >
              <b>{m.requestN(i + 1)}</b> {request && <span className="mono">{`${request.method} ${request.path}`}</span>}
            </button>
          ))}
        </div>
      )}
      <div className="msg-cols">
        <div className="msg-source">
          {!exchange.request && <p className="msg-missing muted">{m.noRequest}</p>}
          {messages.map(article)}
          {!exchange.response && <p className="msg-missing muted">{m.noResponse}</p>}
          {gap && <p className="msg-warn">{m.gap}</p>}
          {clipped && <p className="muted">{m.tooLong}</p>}
        </div>
        <aside className={`card msg-explain ${told.tone}`} aria-live="polite">
          <div className={leaving ? 'leaving' : ''} key={key}>
            <p className="muted">{told.where}</p>
            <h2>{told.title}</h2>
            {told.warn && <p className="msg-warn">{told.warn}</p>}
            {told.help.map((text) => (
              <p key={text}>{text}</p>
            ))}
            {told.fields.length > 0 && (
              <dl>
                {told.fields.map((field) => (
                  <div key={field.label}>
                    <dt className="muted">{field.label}</dt>
                    <dd>
                      <span className="mono">{field.value}</span>
                      {field.help}
                    </dd>
                  </div>
                ))}
              </dl>
            )}
          </div>
          <div className="msg-steps">
            <button className="btn" onClick={() => step(current - 1)} disabled={current === 0}>
              {m.prevLine}
            </button>
            <button className="btn" onClick={() => step(current + 1)} disabled={current === all.length - 1}>
              {m.nextLine}
            </button>
          </div>
        </aside>
      </div>
    </div>
  );
}
