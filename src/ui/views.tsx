import { Fragment, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { endpointAddr, endpointName, flowGuide, flowTitle } from '../core/describe.ts';
import { findings } from '../core/diagnose.ts';
import { TCP_FLAGS } from '../core/dissect.ts';
import { timing } from '../core/timing.ts';
import type { RawPacket } from '../core/reader.ts';
import { PacketDetail } from './Detail.tsx';
import { copyFlowImage, drawFlow, saveFlowImage } from './exportFlow.ts';
import { SharePanel } from './Share.tsx';
import type { Flow, LayerId, Packet, Stage } from '../core/types.ts';
import type { Messages } from '../i18n/index.ts';
import { useMessages } from './locale.ts';
import { settle, slideFrom, snapshot, useSmoothHeight, type Snapshot } from './motion.ts';

export const seconds = (ts: number, t0: number, L: Messages) => L.ui.seconds((ts - t0).toFixed(3));

export function Badge({ app }: { app: string }) {
  return (
    <span className="badge" data-app={app}>
      {app}
    </span>
  );
}

const FLOW_LIMIT = 500;

export function FlowList(props: {
  flows: Flow[];
  names: Map<string, string>;
  t0: number;
  problems: Map<number, 'bad' | 'warn'>;
  selected: number | null;
  onSelect: (id: number) => void;
}) {
  const { flows, names, t0, problems, selected, onSelect } = props;
  const L = useMessages();
  return (
    <ul className="flow-list">
      {flows.slice(0, FLOW_LIMIT).map((flow) => {
        const problem = problems.get(flow.id);
        return (
          <li key={flow.id}>
            <button className="flow-item" onClick={() => onSelect(flow.id)} aria-pressed={flow.id === selected}>
              <span>
                {flowTitle(flow, names, L)}
                <span className="muted">
                  <Badge app={flow.app} /> {seconds(flow.firstTs, t0, L)} · {L.ui.packetCount(flow.packets.length)}
                </span>
              </span>
              {problem && (
                <span className={`problem-mark ${problem}`} role="img" aria-label={problem === 'bad' ? L.ui.problemBad : L.ui.problemWarn}>
                  {TONE_ICON[problem]}
                </span>
              )}
            </button>
          </li>
        );
      })}
      {flows.length > FLOW_LIMIT && <li className="empty">{L.ui.tooManyFlows(FLOW_LIMIT)}</li>}
    </ul>
  );
}

/** 한 번에 그리는 패킷 수 */
export const PAGE = 300;

/** 이만큼(초) 조용하면 말풍선 사이에 쉬었다는 표시를 넣는다 */
const QUIET = 0.3;

const SIGNALS = ['SYN', 'FIN', 'RST', 'PSH', 'ACK'];
const FLAG_BITS = new Map(TCP_FLAGS.map(([bit, name]) => [name, bit]));
const hasSignal = (p: Packet, name: string) => p.tcp !== undefined && (p.tcp.flags & FLAG_BITS.get(name)!) !== 0;

/** 두 상대의 이름과 대화의 크기. 대화를 시작한 쪽이 오른쪽이다. */
function Ends({ flow, names }: { flow: Flow; names: Map<string, string> }) {
  const L = useMessages();
  const side = (end: Flow['a'], who: 'me' | 'peer') => {
    const name = endpointName(end, names);
    const addr = endpointAddr(end);
    return (
      <div className={who}>
        <b>{name}</b>
        {addr && addr !== name && <span className="muted mono">{addr}</span>}
      </div>
    );
  };
  return (
    <div className="ends">
      {side(flow.b, 'peer')}
      <p className="muted">
        {[L.ui.packetCount(flow.packets.length), L.ui.bytes(flow.packets.reduce((n, p) => n + p.origLen, 0)), L.timing.duration((flow.lastTs - flow.firstTs) * 1000)].join(' · ')}
      </p>
      {side(flow.a, 'me')}
    </div>
  );
}

const signalsOf = (p: Packet) => SIGNALS.filter((name) => hasSignal(p, name)).join('+');

/** 말풍선 안쪽. 무슨 말인지 한 줄, 그 아래에 시각과 크기, TCP면 번호와 데이터 양을 적는다. */
function Said({ packet: p, flow }: { packet: Packet; flow: Flow }) {
  const L = useMessages();
  const signals = signalsOf(p);
  const tcp = p.layers.find((l) => l.id === 'tcp');
  const facts = [
    seconds(p.ts, flow.firstTs, L),
    L.ui.bytes(p.origLen),
    ...(p.tcp
      ? [tcp?.fields.find((f) => f.label === L.tcp.relative)?.value, p.tcp.payloadLen > 0 && L.ui.dataBytes(p.tcp.payloadLen)]
      : [p.layers.map((l) => l.name).join(' › ')]),
  ];
  return (
    <>
      <span>
        {signals && <b>{signals}</b>}
        {/* 신호 이름을 앞에 따로 적었으니 문장 속의 (SYN)은 뺀다 */}
        {signals ? p.summary.replace(/ \((SYN|SYN\+ACK|ACK|FIN|RST)\)/, '') : p.summary}
      </span>
      <span className="muted">{facts.filter(Boolean).join(' · ')}</span>
    </>
  );
}

/** 대화 전체의 구조. 신호가 몇 개인지, 어떤 단계를 거쳤는지 보여 주고, 누른 패킷은 그 자리에서 펼친다. */
export function WholeFlow(props: {
  flow: Flow;
  names: Map<string, string>;
  limit: number;
  onLimit: (limit: number) => void;
  selected: number | null;
  onSelect: (no: number | null) => void;
}) {
  const { flow, names, limit, onLimit, selected, onSelect } = props;
  const L = useMessages();
  const [signal, setSignal] = useState<string | null>(null);
  /** 보고 있는 계층. 다른 패킷을 펼쳐도 같은 계층을 이어서 본다. */
  const [layerId, setLayerId] = useState<LayerId | null>(null);
  const ref = useRef<HTMLElement>(null);
  /** 방금 누른 말풍선과, 누를 때 화면에서의 자리 */
  const pressed = useRef<{ no: number; top: number; before: Snapshot } | null>(null);
  const total = flow.packets.length;

  // 실시간 캡처에서는 같은 대화에 패킷이 계속 늘어나므로 개수도 함께 본다
  const { counts, groups } = useMemo(() => {
    const counts = SIGNALS.map((name) => ({ name, count: flow.packets.filter((p) => hasSignal(p, name)).length })).filter((s) => s.count > 0);
    const groups: { stage?: Stage; from: number; packets: Packet[] }[] = [];
    flow.packets.forEach((p, i) => {
      const last = groups[groups.length - 1];
      if (last && last.stage === p.stage) last.packets.push(p);
      else groups.push({ stage: p.stage, from: i, packets: [p] });
    });
    return { counts, groups };
  }, [flow, total, L]);

  // 신호를 고르면 그 신호의 첫 패킷이 보이게 한다
  useLayoutEffect(() => {
    if (signal) ref.current!.querySelector('.bubble:not(.dim)')?.scrollIntoView({ block: 'nearest' });
  }, [signal]);

  // 위쪽의 펼친 패킷이 접혀도 누른 말풍선은 제자리에 있어야 한다. 다른 보기에서 고른 패킷이면 그 말풍선을 찾아간다.
  useLayoutEffect(() => {
    const from = pressed.current;
    pressed.current = null;
    if (from) settle(ref.current!);
    const bubble = ref.current!.querySelector<HTMLElement>(`[data-no="${from?.no ?? selected}"]`);
    if (!bubble) return;
    // 휴대폰에서는 이 칸이 아니라 페이지 전체가 스크롤된다
    const box = ref.current!.parentElement!;
    const own = getComputedStyle(box).overflowY === 'auto';
    const scroller = own ? box : document.scrollingElement!;
    const highest = (own ? box.getBoundingClientRect().top : 0) + 12;
    const lowest = own ? box.getBoundingClientRect().bottom : window.innerHeight;
    const { top } = bubble.getBoundingClientRect();
    let by = top - (from?.top ?? highest);
    // 펼친 내용이 아래로 잘리면, 말풍선이 화면 위로 나가지 않는 만큼만 올린다
    const opened = bubble.nextElementSibling;
    if (opened?.matches('.packet')) by += Math.max(0, Math.min(opened.getBoundingClientRect().bottom + 12 - by - lowest, top - by - highest));
    scroller.scrollTop += by;
    if (from) slideFrom(ref.current!, from.before);
  }, [selected]);

  function pickSignal(name: string) {
    if (name === signal) return setSignal(null);
    setSignal(name);
    const first = flow.packets.findIndex((p) => hasSignal(p, name));
    if (first >= limit) onLimit(Math.ceil((first + 1) / PAGE) * PAGE);
  }

  return (
    <section className="card" data-slides ref={ref}>
      {counts.length > 0 && (
        <div className="signals" role="group" aria-label={L.ui.signals}>
          <span className="muted">{L.ui.signals}</span>
          {counts.map(({ name, count }) => (
            <button key={name} onClick={() => pickSignal(name)} aria-pressed={name === signal}>
              {name} <b>{count.toLocaleString(L.tag)}</b>
            </button>
          ))}
        </div>
      )}
      <Ends flow={flow} names={names} />
      {groups
        .filter((g) => g.from < limit)
        .map((g) => (
          <div key={g.from} className={g.stage ? 'stage' : 'stage plain'} data-slide={`stage-${g.from}`}>
            {g.stage && (
              <div>
                <h2>{L.flow.stages[g.stage]}</h2>
                <p className="muted">{L.ui.packetCount(g.packets.length)}</p>
              </div>
            )}
            <div className="talk">
              {g.packets.slice(0, limit - g.from).map((p, i) => {
                const before = flow.packets[g.from + i - 1];
                const quiet = before ? p.ts - before.ts : 0;
                const open = p.no === selected;
                return (
                  <Fragment key={p.no}>
                    {quiet >= QUIET && (
                      <p className="quiet" data-slide={`quiet-${p.no}`}>
                        {L.ui.quiet(quiet.toFixed(1))}
                      </p>
                    )}
                    <button
                      className={`bubble ${p.fromA ? 'me' : 'peer'}${signal && !hasSignal(p, signal) ? ' dim' : ''}`}
                      data-no={p.no}
                      data-slide={p.no}
                      aria-expanded={open}
                      onClick={(e) => {
                        pressed.current = { no: p.no, top: e.currentTarget.getBoundingClientRect().top, before: snapshot(ref.current!) };
                        onSelect(open ? null : p.no);
                      }}
                    >
                      <Said packet={p} flow={flow} />
                    </button>
                    {open && <PacketDetail packet={p} layerId={layerId} onLayer={setLayerId} inline />}
                  </Fragment>
                );
              })}
            </div>
          </div>
        ))}
      {total > limit && (
        <button className="btn more" onClick={() => onLimit(limit + PAGE)}>
          {L.ui.more((total - limit).toLocaleString(L.tag))}
        </button>
      )}
    </section>
  );
}

/** 패킷이 이보다 많으면 점 대신 끌어서 옮기는 막대를 쓴다 */
const DOTS = 20;

/** 패킷을 하나씩 순서대로 따라가며 안쪽까지 들여다본다 */
export function StepView({ flow, names, selected, onSelect }: { flow: Flow; names: Map<string, string>; selected: Packet | null; onSelect: (no: number) => void }) {
  const L = useMessages();
  /** 보고 있는 계층. 다른 패킷으로 넘어가도 같은 계층을 이어서 본다. */
  const [layerId, setLayerId] = useState<LayerId | null>(null);
  const { packets } = flow;
  const at = selected ? packets.indexOf(selected) : 0;
  const packet = packets[at];
  const before = packets[at - 1];
  const after = packets[at + 1];
  const cardRef = useRef<HTMLElement>(null);
  const talkRef = useRef<HTMLDivElement>(null);
  const moved = useRef<Snapshot | null>(null);

  useSmoothHeight(talkRef, String(packet.no));
  useLayoutEffect(() => {
    const from = moved.current;
    moved.current = null;
    if (!from) return;
    settle(cardRef.current!);
    slideFrom(cardRef.current!, from);
  }, [packet]);

  function go(to: Packet) {
    if (to === packet) return;
    moved.current = snapshot(cardRef.current!);
    onSelect(to.no);
  }

  /** 앞뒤 패킷은 흐리게. 누르면 그 패킷으로 간다. */
  const near = (p: Packet) => (
    <button key={p.no} data-slide={p.no} className={`bubble near ${p.fromA ? 'me' : 'peer'}`} onClick={() => go(p)}>
      <Said packet={p} flow={flow} />
    </button>
  );
  const pause = (from: Packet | undefined, to: Packet | undefined) =>
    from &&
    to &&
    to.ts - from.ts >= QUIET && (
      <p key={`quiet-${to.no}`} data-slide={`quiet-${to.no}`} className="quiet">
        {L.ui.quiet((to.ts - from.ts).toFixed(1))}
      </p>
    );
  return (
    <>
      <section className="card" data-slides ref={cardRef}>
        <Ends flow={flow} names={names} />
        <div className="talk step-talk" ref={talkRef}>
          {[
            before && near(before),
            pause(before, packet),
            <div key={packet.no} data-slide={packet.no} className={`bubble now ${packet.fromA ? 'me' : 'peer'}`}>
              <Said packet={packet} flow={flow} />
            </div>,
            pause(packet, after),
            after && near(after),
          ]}
        </div>
        <div className="step-nav">
          <button className="btn" onClick={() => go(before)} disabled={!before}>
            {L.ui.prevPacket}
          </button>
          <div className="step-place">
            {packets.length <= DOTS ? (
              <div className="dots">
                {packets.map((p, i) => (
                  <button key={p.no} onClick={() => go(p)} aria-label={`${i + 1}. ${p.summary}`} aria-current={i === at || undefined} />
                ))}
              </div>
            ) : (
              <input
                id="packet-place"
                type="range"
                min={0}
                max={packets.length - 1}
                value={at}
                onChange={(e) => go(packets[Number(e.target.value)])}
                aria-label={L.ui.packetPlace}
              />
            )}
            <span className="muted">
              {(at + 1).toLocaleString(L.tag)} / {packets.length.toLocaleString(L.tag)}
            </span>
          </div>
          <button className="btn primary" onClick={() => go(after)} disabled={!after}>
            {L.ui.nextPacket}
          </button>
        </div>
      </section>
      <PacketDetail packet={packet} layerId={layerId} onLayer={setLayerId} />
    </>
  );
}

const TONE_ICON = { ok: '✓', info: 'i', warn: '!', bad: '×' } as const;

/** 대화의 결론 한 줄. 나머지 진단과 걸린 시간은 "자세히"에 있다. */
export function Verdict({ flow, names, now }: { flow: Flow; names: Map<string, string>; now: number }) {
  const L = useMessages();
  const m = L.timing;
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useSmoothHeight(ref, String(open));
  const list = findings(flow, names, L, now);
  const { phases, totalMs, slowest } = timing(flow);
  const main = (['bad', 'warn', 'ok', 'info'] as const).map((tone) => list.find((f) => f.tone === tone)).find(Boolean);
  const problem = main?.tone === 'bad' || main?.tone === 'warn';
  return (
    <div className="verdict" ref={ref}>
      <p>
        {main && (
          <b className={main.tone}>
            <span aria-hidden>{TONE_ICON[main.tone]}</span> {main.title}
          </b>
        )}
        <button className="text-btn" onClick={() => setOpen(!open)} aria-expanded={open}>
          {open ? L.ui.less : L.ui.details}
        </button>
      </p>
      {!open && problem && <p>{main.detail}</p>}
      {open && (
        <div className="verdict-more">
          <p>{flowGuide(flow, L)}</p>
          {list.length > 0 && (
            <section>
              <h2>{L.diag.heading}</h2>
              <ul>
                {list.map((finding) => (
                  <li key={finding.title}>
                    <b className={finding.tone}>
                      <span aria-hidden>{TONE_ICON[finding.tone]}</span> {finding.title}
                    </b>
                    <p className="muted">{finding.detail}</p>
                  </li>
                ))}
              </ul>
            </section>
          )}
          {phases.length > 0 && (
            <section>
              <h2>{m.heading}</h2>
              <ul>
                {phases.map((phase, i) => (
                  <li key={i}>
                    {m.labels[phase.kind]} <b>{m.duration(phase.ms)}</b> {phase.slow && <b className="warn">{m.slow}</b>}
                    <p className="muted">
                      {phase.slow ? m.slowHint[phase.kind] : m.help[phase.kind]}
                      {phase.count && phase.count > 1 ? ` (${m.measured(phase.count, m.duration(phase.min!), m.duration(phase.max!))})` : ''}
                    </p>
                  </li>
                ))}
              </ul>
              <p className="muted">
                {slowest ? `${m.slowest(m.labels[slowest.kind], m.duration(slowest.ms))} ` : ''}
                {m.total(m.duration(totalMs))}
              </p>
            </section>
          )}
        </div>
      )}
    </div>
  );
}

/** 대화를 링크나 이미지로 내보낸다 */
export function ShareView({ flow, raws, names, limit }: { flow: Flow; raws: RawPacket[]; names: Map<string, string>; limit: number }) {
  return (
    <div className="share-view">
      <SharePanel flow={flow} raws={raws} />
      <div className="share-image">
        <ExportButtons flow={flow} shown={flow.packets.slice(0, limit)} names={names} />
      </div>
    </div>
  );
}

/** 지금 보이는 대화 흐름을 이미지로 저장하거나 복사한다 */
function ExportButtons({ flow, shown, names }: { flow: Flow; shown: Packet[]; names: Map<string, string> }) {
  const L = useMessages();
  const [copy, setCopy] = useState<'idle' | 'done' | 'failed'>('idle');
  const draw = () => drawFlow(flow, shown, names, L);
  const name = `wiresalmon-${flow.id}-${flow.app.toLowerCase()}.png`;
  async function copyImage() {
    try {
      await copyFlowImage(draw());
      setCopy('done');
    } catch {
      setCopy('failed');
    }
    setTimeout(() => setCopy('idle'), 2000);
  }
  return (
    <>
      <button className="btn" onClick={() => void saveFlowImage(draw(), name)}>
        {L.ui.exportImage}
      </button>
      <button className="btn" onClick={() => void copyImage()}>
        {copy === 'done' ? L.ui.copied : copy === 'failed' ? L.ui.copyFailed : L.ui.copyImage}
      </button>
    </>
  );
}

const ROW = 34;

/** Wireshark식 전체 패킷 목록. 보이는 줄만 그린다. */
export function PacketTable(props: { packets: Packet[]; t0: number; selected: number | null; onSelect: (p: Packet) => void }) {
  const { packets, t0, selected, onSelect } = props;
  const L = useMessages();
  const ref = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(600);
  // 패킷을 보고 돌아오면 보던 줄이 다시 보이게 한다
  useLayoutEffect(() => {
    const at = packets.findIndex((p) => p.no === selected);
    if (at > 0) ref.current!.scrollTop = Math.max(0, at * ROW - ref.current!.clientHeight / 2);
  }, []);
  useEffect(() => {
    const el = ref.current!;
    const observer = new ResizeObserver(() => setHeight(el.clientHeight));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);
  const first = Math.max(0, Math.floor(top / ROW) - 10);
  const last = Math.min(packets.length, first + Math.ceil(height / ROW) + 20);
  return (
    <div className="ptable" ref={ref} onScroll={(e) => setTop(e.currentTarget.scrollTop)}>
      <div className="prow phead">
        <span>{L.ui.colNo}</span>
        <span>{L.ui.colTime}</span>
        <span>{L.ui.colSrc}</span>
        <span>{L.ui.colDst}</span>
        <span>{L.ui.colKind}</span>
        <span>{L.ui.colWhat}</span>
      </div>
      <div style={{ height: packets.length * ROW, position: 'relative' }}>
        {packets.slice(first, last).map((p, i) => (
          <button key={p.no} className={`prow ${p.no === selected ? 'on' : ''}`} style={{ top: (first + i) * ROW }} onClick={() => onSelect(p)}>
            <span className="mono">{p.no}</span>
            <span className="mono">{seconds(p.ts, t0, L)}</span>
            <span className="mono">{p.src}</span>
            <span className="mono">{p.dst}</span>
            <span>
              <Badge app={p.proto} />
            </span>
            <span>{p.summary}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
