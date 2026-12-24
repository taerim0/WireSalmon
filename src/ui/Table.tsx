import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { flowTitle } from '../core/describe.ts';
import { explainRow, packetProblem } from '../core/row.ts';
import type { Session } from '../core/session.ts';
import type { Packet } from '../core/types.ts';
import { useMessages } from './locale.ts';
import { useLeaving } from './motion.ts';

/** 줄 높이 (rem). style.css의 .prow, .phead 높이와 같아야 한다. */
const ROW_REM = 1.75;
const HEAD_REM = 2.625;

const remInPx = () => parseFloat(getComputedStyle(document.documentElement).fontSize);

/** Wireshark식 전체 패킷 목록과, 고른 줄의 칸마다 붙는 설명 */
export function PacketTable(props: {
  session: Session;
  packets: Packet[];
  problems: Map<number, 'bad' | 'warn'>;
  selected: number;
  onSelect: (no: number) => void;
  onOpen: (p: Packet) => void;
}) {
  const { session, packets, problems, selected, onSelect, onOpen } = props;
  const L = useMessages();
  const at = packets.findIndex((p) => p.no === selected);
  const packet = packets[at];
  const flow = session.flows[packet.flowId! - 1];
  const [{ told, key }, leaving] = useLeaving(
    {
      told: { packet, title: flowTitle(flow, session.names, L), cells: explainRow(packet, session.packets[packet.no - 2], flow, session.names, session.t0, L) },
      key: packet.no,
    },
    String(packet.no),
    L.tag,
  );
  const go = (to: number) => onSelect(packets[to].no);

  return (
    <div className="packets-view">
      <Rows packets={packets} t0={session.t0} problems={problems} at={at} onSelect={onSelect} />
      <section className={`card row-explain ${told.packet.fromA ? 'me' : 'peer'}`} aria-live="polite">
        <div className="row-head">
          <div className={leaving ? 'leaving' : ''} key={key}>
            <p className="muted">{L.row.where(told.packet.no.toLocaleString(L.tag), told.title)}</p>
            <h2>{told.packet.summary}</h2>
          </div>
          <div className="row-steps">
            <button className="btn" onClick={() => go(at - 1)} disabled={at === 0}>
              {L.ui.prevPacket}
            </button>
            <button className="btn" onClick={() => go(at + 1)} disabled={at === packets.length - 1}>
              {L.ui.nextPacket}
            </button>
            <button className="btn primary" onClick={() => onOpen(packet)}>
              {L.row.open}
            </button>
          </div>
        </div>
        <dl className={leaving ? 'leaving' : ''} key={`cells ${key}`}>
          {told.cells.map((cell) => (
            <div key={cell.label}>
              <dt className="muted">{cell.label}</dt>
              <dd>
                <b>{cell.value}</b>
                {cell.help}
              </dd>
            </div>
          ))}
        </dl>
      </section>
    </div>
  );
}

/** 보이는 줄만 그린다 */
function Rows(props: { packets: Packet[]; t0: number; problems: Map<number, 'bad' | 'warn'>; at: number; onSelect: (no: number) => void }) {
  const { packets, t0, problems, at, onSelect } = props;
  const L = useMessages();
  const ref = useRef<HTMLDivElement>(null);
  const shown = useRef(false);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(600);
  /** 화면 너비에 따라 전체 크기가 달라지면 줄 높이도 달라진다 */
  const [rem, setRem] = useState(remInPx);
  const ROW = ROW_REM * rem;
  const HEAD = HEAD_REM * rem;
  const no = packets[at].no;

  // 고른 줄이 가려져 있으면 보이는 곳까지만 옮긴다. 처음 열 때는 가운데에 둔다.
  useLayoutEffect(() => {
    const el = ref.current!;
    const y = at * ROW;
    const room = el.clientHeight - HEAD;
    if (!shown.current) el.scrollTop = y > room - ROW ? y - room / 2 : 0;
    else if (y < el.scrollTop) el.scrollTop = y;
    else if (y + ROW > el.scrollTop + room) el.scrollTop = y + ROW - room;
    shown.current = true;
    setTop(el.scrollTop);
  }, [no]);
  useEffect(() => {
    const el = ref.current!;
    const observer = new ResizeObserver(() => {
      setHeight(el.clientHeight);
      setRem(remInPx());
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const drawn = Math.ceil(height / ROW) + 20;
  // 검색으로 줄이 갑자기 줄어도 빈 표가 되지 않게 끝을 넘지 않는다
  const first = Math.max(0, Math.min(Math.floor(top / ROW) - 10, packets.length - drawn));
  const last = Math.min(packets.length, first + drawn);
  // 둘째 이름은 Wireshark의 칸 이름이다. 나중에 Wireshark를 열어도 같은 칸을 찾을 수 있다.
  const columns = [
    [L.ui.colNo, 'No.'],
    [L.ui.colTime, 'Time'],
    [L.ui.colSrc, 'Source'],
    [L.ui.colDst, 'Destination'],
    [L.ui.colKind, 'Protocol'],
    [L.ui.colSize, 'Length'],
    [L.ui.colWhat, 'Info'],
  ];
  return (
    <div className="ptable" ref={ref} onScroll={(e) => setTop(e.currentTarget.scrollTop)}>
      <div className="prow phead">
        {columns.map(([name, original]) => (
          <span key={original}>
            {name}
            {original !== name && <small>{original}</small>}
          </span>
        ))}
      </div>
      <div style={{ height: packets.length * ROW, position: 'relative' }}>
        {packets.slice(first, last).map((p, i) => {
          const problem = packetProblem(p, problems.get(p.flowId!));
          return (
            <button key={p.no} className="prow" style={{ top: (first + i) * ROW }} aria-pressed={p.no === no} onClick={() => onSelect(p.no)}>
              <span>{p.no}</span>
              <span>{(p.ts - t0).toFixed(3)}</span>
              <span>{p.src}</span>
              <span>{p.dst}</span>
              <span>{p.proto}</span>
              <span>{p.origLen}</span>
              <span>
                {problem && (
                  <b className={problem} role="img" aria-label={problem === 'bad' ? L.ui.problemBad : L.ui.problemWarn}>
                    !{' '}
                  </b>
                )}
                {p.summary}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
