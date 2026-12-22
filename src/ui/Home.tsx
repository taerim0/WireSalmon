import { Fragment, useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import { hex } from '../core/bytes.ts';
import { CaptureReader } from '../core/reader.ts';
import { buildWebVisitSample, COURSE, SAMPLE_LAYERS, SAMPLE_STEPS, TOUR_ID, type CourseSample } from '../core/sample.ts';
import { Session } from '../core/session.ts';
import type { LayerId, Packet } from '../core/types.ts';
import type { Messages } from '../i18n/index.ts';
import { useMessages } from './locale.ts';
import { isMoving, move, stopMoving, useLeaving, useSmoothHeight } from './motion.ts';

/**
 * 비교에 쓰는 패킷. head와 info는 같은 캡처를 읽은 tshark(-n)의 실제 출력이라 번역하지 않는다.
 * 쉬운 말은 사전의 home.tour에 같은 순서로 들어 있다.
 */
const TOUR: { no: number; from: 'me' | 'dns' | 'web'; head: string; info: string }[] = [
  { no: 7, from: 'me', head: '7  0.576000  192.168.0.10 → 8.8.8.8  DNS', info: 'Standard query 0x1a2b A example.com' },
  { no: 8, from: 'dns', head: '8  0.600000  8.8.8.8 → 192.168.0.10  DNS', info: 'Standard query response 0x1a2b A example.com A 93.184.216.34' },
  { no: 9, from: 'me', head: '9  0.630000  192.168.0.10 → 93.184.216.34  TCP', info: '51000 → 80 [SYN] Seq=0 Win=64240 Len=0' },
  { no: 10, from: 'web', head: '10  0.648000  93.184.216.34 → 192.168.0.10  TCP', info: '80 → 51000 [SYN, ACK] Seq=0 Ack=1 Win=64240 Len=0' },
  { no: 12, from: 'me', head: '12  0.651000  192.168.0.10 → 93.184.216.34  HTTP', info: 'GET / HTTP/1.1' },
  { no: 14, from: 'web', head: '14  0.676000  93.184.216.34 → 192.168.0.10  TCP', info: 'HTTP/1.1 200 OK [TCP segment of a reassembled PDU]' },
];

/** 첫 화면에서는 계층마다 꼭 볼 항목만 보여 준다 (fields의 순번) */
const KEY_FIELDS: Partial<Record<LayerId, number[]>> = { eth: [0, 1], ipv4: [0, 1, 2], tcp: [1, 2, 3], udp: [0, 1], dns: [0, 2, 3], http: [0, 1, 2] };

/** 설명의 첫 문장만 쓴다. 전체 설명은 캡처를 열면 나온다. */
function firstSentence(text: string, L: Messages): string {
  const [first] = new Intl.Segmenter(L.tag, { granularity: 'sentence' }).segment(text);
  return first?.segment.trim() ?? '';
}

export interface LiveControl {
  interfaces: { id: string; name: string; address: string | null }[] | null;
  iface: string;
  onIface: (id: string) => void;
  onStart: () => void;
}

export function Home({ onOpenFile, live }: { onOpenFile: () => void; live: LiveControl }) {
  const L = useMessages();
  const [picked, setPicked] = useState(2);
  const packets = useMemo(() => {
    const session = new Session(L);
    for (const raw of new CaptureReader().push(buildWebVisitSample(L.sampleBodyLine))) session.add(raw);
    return TOUR.map(({ no }) => session.packets[no - 1]);
  }, [L]);

  return (
    <main className="landing">
      <div className="hero">
        <div className="wrap">
          <h1>WireSalmon</h1>
          <p className="hero-intro">{L.home.intro}</p>
          <div className="hero-actions">
            <a className="big-btn primary" href={`#sample=${TOUR_ID}`}>
              {L.home.openTour}
            </a>
            <button className="big-btn" onClick={onOpenFile}>
              {L.home.openFile}
            </button>
          </div>
          <p className="hero-note">{L.home.privacy}</p>
        </div>
      </div>

      <div className="wrap landing-body">
        <Comparison picked={picked} onPick={setPicked} />
        <LayerTour packet={packets[picked]} />
        <Course />
        <Live {...live} />
      </div>
    </main>
  );
}

/** 같은 패킷을 Wireshark의 표기와 쉬운 말로 나란히 놓는다 */
function Comparison({ picked, onPick }: { picked: number; onPick: (i: number) => void }) {
  const { home } = useMessages();
  const who = { me: home.me, dns: home.dnsServer, web: 'example.com' };
  const rowsRef = useRef<HTMLDivElement>(null);
  const markRef = useRef<HTMLSpanElement>(null);
  const shown = useRef(picked);

  // 고른 줄의 강조가 다음 줄로 미끄러져 가고, 설명은 그 자리에서 접히고 펼쳐진다
  useLayoutEffect(() => {
    const rows = rowsRef.current!;
    const mark = markRef.current!;
    const place = () => {
      const row = rows.querySelector<HTMLElement>('[aria-pressed="true"]')!;
      const box = { top: `${row.offsetTop + 1}px`, height: `${row.offsetHeight - 1}px` };
      Object.assign(mark.style, box);
      return box;
    };
    if (shown.current !== picked) {
      const { top, height } = getComputedStyle(mark);
      const whys = [...rows.querySelectorAll<HTMLElement>('.pair-why')].map((el, i) => ({
        el,
        from: isMoving(el) ? el.offsetHeight : i === shown.current ? el.scrollHeight : 0,
      }));
      shown.current = picked;
      for (const el of [mark, ...whys.map((w) => w.el)]) stopMoving(el);
      const target = place();
      const steps = whys.map(({ el, from }) => ({ el, from, to: el.offsetHeight })).filter(({ from, to }) => from !== to);
      for (const { el, from, to } of steps) {
        const visibility = 'visible';
        move(el, [
          { height: `${from}px`, opacity: from > to ? 1 : 0, visibility },
          { height: `${to}px`, opacity: from > to ? 0 : 1, visibility },
        ]);
      }
      move(mark, [{ top, height }, target])?.finished.then(place, () => {});
    }
    place();
    // 창 크기나 언어가 바뀌어 줄 높이가 달라져도 따라간다
    const watch = new ResizeObserver(place);
    watch.observe(rows);
    return () => watch.disconnect();
  }, [picked]);

  return (
    <section className="box compare">
      <div className="compare-heads">
        <h2>Wireshark</h2>
        <h2>WireSalmon</h2>
      </div>
      <div className="compare-rows" ref={rowsRef}>
        <span className="pair-mark" ref={markRef} aria-hidden />
        {TOUR.map((row, i) => (
          <button key={row.no} className="pair" onClick={() => onPick(i)} aria-pressed={i === picked}>
            <span className="pair-raw mono" lang="en">
              <span>{row.head}</span>
              <span>{row.info}</span>
            </span>
            <span className="pair-plain">
              <span className="pair-say">
                <b className={row.from === 'me' ? 'me' : 'peer'}>{who[row.from]}</b> {home.tour[i].say}
              </span>
              <span className="pair-why">{home.tour[i].why}</span>
            </span>
          </button>
        ))}
      </div>
    </section>
  );
}

/** 차례로 나타나는 것들의 순번 (style.css의 --i) */
const order = (i: number) => ({ '--i': i }) as CSSProperties;

/** 고른 패킷을 계층으로 나누고, 그 계층이 실제 바이트의 어디인지 보여 준다 */
function LayerTour({ packet: target }: { packet: Packet }) {
  const L = useMessages();
  const { home } = L;
  const [packet, leaving] = useLeaving(target, String(target.no));
  const { layers, data } = packet;
  const [picked, setPicked] = useState<LayerId | null>(null);
  const [hover, setHover] = useState<LayerId | null>(null);
  // 고른 계층이 이 패킷에 없으면 가장 안쪽 계층을 보여 준다
  const layer = layers.find((l) => l.id === picked) ?? layers[layers.length - 1];
  const marked = layers.find((l) => l.id === hover) ?? layer;
  // 막대와 바이트는 누르는 즉시 바뀌고, 설명 글만 이전 것이 사라진 뒤에 바뀐다
  const [told, textLeaving] = useLeaving(layer, layer.id, String(packet.no));
  const fields = (KEY_FIELDS[told.id] ?? [0, 1, 2]).map((i) => told.fields[i]).filter(Boolean);
  const rest = told.fields.length - fields.length;
  const colsRef = useRef<HTMLDivElement>(null);
  useSmoothHeight(colsRef, `${packet.no} ${told.id}`);

  /** 바이트마다 그것이 속한 가장 안쪽 계층 */
  const owner = (offset: number) => layers.findLast((l) => offset >= l.start && offset < l.end)?.id ?? null;

  const rows = [];
  for (let o = 0; o < data.length; o += 16) {
    const cells = Array.from(data.subarray(o, o + 16), (byte, i) => ({
      byte,
      key: i,
      onMouseEnter: () => setHover(owner(o + i)),
      className: o + i >= marked.start && o + i < marked.end ? 'on' : undefined,
    }));
    rows.push(
      <Fragment key={o}>
        <span className="tour-offset" style={order(o / 16)}>
          {hex(o, 4)}
        </span>
        <span className="tour-hex" style={order(o / 16)}>
          {cells.map(({ byte, key, ...rest }) => (
            <span key={key} {...rest}>
              {hex(byte)}
            </span>
          ))}
        </span>
        <span className="tour-ascii" style={order(o / 16)}>
          {cells.map(({ byte, key, ...rest }) => (
            <span key={key} {...rest}>
              {byte >= 32 && byte < 127 ? String.fromCharCode(byte) : '·'}
            </span>
          ))}
        </span>
      </Fragment>,
    );
  }

  return (
    <section>
      <h2>{home.layersTitle}</h2>
      <p className="sub">{home.layersIntro}</p>
      <div className={leaving ? 'box leaving' : 'box'}>
        <div className="tour-head" key={packet.no}>
          <h3>{packet.summary}</h3>
          <span className="sub">{home.packet(packet.no, packet.origLen)}</span>
        </div>
        <div className="layer-bar" key={`bar ${packet.no}`} role="group" aria-label={home.layersPick}>
          {layers.map((l, i) => (
            <button
              key={l.id}
              data-layer={l.id}
              className={l === marked ? 'on' : ''}
              aria-pressed={l === layer}
              style={{ flexGrow: l.end - l.start, ...order(i) }}
              onClick={() => setPicked(l.id)}
              onMouseEnter={() => setHover(l.id)}
              onMouseLeave={() => setHover(null)}
            >
              <b>{l.name}</b>
              <span>{l.end - l.start} B</span>
            </button>
          ))}
        </div>
        <div className="tour-cols" ref={colsRef}>
          <div className={textLeaving ? 'tour-text leaving' : 'tour-text'} key={`${packet.no} ${told.id}`}>
            <p className="tour-role" data-layer={told.id}>
              <b>{told.name}</b> <span className="sub">{told.osi}</span>
              <br />
              {firstSentence(told.role, L)}
            </p>
            <dl>
              {fields.map((field, i) => (
                <div key={i} className="tour-field">
                  <dt>{field.label}</dt>
                  <dd>
                    <span className="mono">{field.value}</span>
                    {field.help && <small>{firstSentence(field.help, L)}</small>}
                  </dd>
                </div>
              ))}
            </dl>
            {rest > 0 && <p className="sub tour-rest">{home.moreFields(rest)}</p>}
          </div>
          <div className="tour-bytes" data-layer={marked.id}>
            <div className="tour-bytes-head">
              <h3>{L.ui.rawBytes}</h3>
              <b>{L.ui.showing(marked.name)}</b>
            </div>
            <p className="sub">{home.bytesHint}</p>
            <div className="tour-dump mono" key={packet.no} onMouseLeave={() => setHover(null)}>
              {rows}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}

type Numbered = CourseSample & { no: number };
const NUMBERED: Numbered[] = COURSE.map((sample, i) => ({ ...sample, no: i + 1 }));

function Course() {
  const L = useMessages();
  const { home } = L;
  const [chosen, setView] = useState<'step' | 'layer'>('step');
  const [view, leaving] = useLeaving(chosen, chosen);
  const courseRef = useRef<HTMLDivElement>(null);
  useSmoothHeight(courseRef, view);
  const groups: { name: string; goal?: string; items: Numbered[] }[] =
    view === 'step'
      ? SAMPLE_STEPS.map((step) => ({ ...L.sampleSteps[step], items: NUMBERED.filter((s) => s.step === step) }))
      : SAMPLE_LAYERS.map((layer) => ({ name: L.sampleLayers[layer], items: NUMBERED.filter((s) => s.layer === layer) }));
  // 세로로 읽는 세 칸. 높이가 비슷해지도록 묶음을 나눠 담는다.
  const columns = view === 'step' ? [groups.slice(0, 2), groups.slice(2, 4), groups.slice(4)] : [groups.slice(0, 1), groups.slice(1, 2), groups.slice(2)];
  return (
    <section>
      <div className="course-head">
        <h2>{home.samplesTitle}</h2>
        <div className="segmented" role="group" aria-label={home.samplesView}>
          <button aria-pressed={chosen === 'step'} onClick={() => setView('step')}>
            {home.byStep}
          </button>
          <button aria-pressed={chosen === 'layer'} onClick={() => setView('layer')}>
            {home.byLayer}
          </button>
        </div>
      </div>
      <div className={leaving ? 'course leaving' : 'course'} ref={courseRef}>
        {columns.map((column, i) => (
          <div key={i} className="course-col">
            {column.map((group, j) => (
              <div key={group.name} className="box" style={order(i + j)}>
                <div className="course-group">
                  <h3>{group.name}</h3>
                  {group.goal && <p className="sub">{group.goal}</p>}
                </div>
                <ul>
                  {group.items.map((sample) => (
                    <li key={sample.id}>
                      <a href={`#sample=${sample.id}`}>
                        <span className="course-no">{sample.no}</span>
                        <span className="course-text">
                          <b>{L.samples[sample.id].title}</b>
                          <span className="sub">{L.samples[sample.id].line}</span>
                        </span>
                        <span className="course-tag" data-layer={sample.protocol === 'IP' ? 'ipv4' : sample.protocol.toLowerCase()}>
                          {sample.protocol}
                        </span>
                      </a>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        ))}
      </div>
    </section>
  );
}

function Live({ interfaces, iface, onIface, onStart }: LiveControl) {
  const { home, ui } = useMessages();
  return (
    <section>
      <h2>{home.liveTitle}</h2>
      <div className="box live-box">
        {interfaces?.length ? (
          <>
            <p>{home.liveOn}</p>
            <div className="live-row">
              <select id="home-interface" value={iface} onChange={(e) => onIface(e.target.value)} aria-label={ui.interfaceLabel}>
                {interfaces.map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.name}
                    {i.address ? ` (${i.address})` : ''}
                  </option>
                ))}
              </select>
              <button className="big-btn" onClick={onStart}>
                {home.liveStart}
              </button>
            </div>
          </>
        ) : (
          <>
            <p>{home.liveOff}</p>
            <details>
              <summary>{home.liveHow}</summary>
              <ol>
                {home.liveSteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </details>
          </>
        )}
      </div>
    </section>
  );
}
