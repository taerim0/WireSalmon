import { useEffect, useLayoutEffect, useRef, useState, type MouseEvent, type PointerEvent } from 'react';
import { hex } from '../core/bytes.ts';
import type { Field, Layer, LayerId, Packet } from '../core/types.ts';
import { useMessages } from './locale.ts';
import { settle, slideFrom, snapshot, useSmoothHeight, type Snapshot } from './motion.ts';

const HEX_LIMIT = 2048;

const inside = (at: [number, number] | undefined, offset: number) => at !== undefined && offset >= at[0] && offset < at[1];

/** 이 바이트가 적고 있는 항목. 겹치면 더 좁은 쪽이 정확하다. 없으면 -1 */
function fieldAt(layer: Layer, offset: number): number {
  let best = -1;
  layer.fields.forEach(({ at }, i) => {
    // 다음 계층까지 가리키는 항목(TCP의 담긴 데이터)은 그 바이트의 주인이 아니다
    if (!at || at[1] > layer.end || !inside(at, offset)) return;
    const now = layer.fields[best]?.at;
    if (!now || at[1] - at[0] < now[1] - now[0]) best = i;
  });
  return best;
}

/** 바이트 하나가 어느 계층의 몇 번째 항목인지. 항목이 없으면 index가 -1이다. */
interface Spot {
  layer: Layer;
  index: number;
}

/**
 * 패킷 안쪽. 계층을 하나씩 골라 보고, 항목을 누르면 뜻과 그 바이트가, 바이트를 누르면 그 항목이 표시된다.
 * 마우스를 올리면 누르기 전에도 서로 짝이 되는 곳을 옅게 알려 준다.
 */
export function PacketDetail(props: { packet: Packet; layerId: LayerId | null; onLayer: (id: LayerId) => void; inline?: boolean }) {
  const { packet, layerId, onLayer, inline } = props;
  const L = useMessages();
  const { layers, data } = packet;
  const [picked, setPicked] = useState(0);
  const [hover, setHover] = useState<Spot | null>(null);
  const holdRef = useRef<HTMLDivElement>(null);
  const fieldsRef = useRef<HTMLDivElement>(null);
  const before = useRef<Snapshot | null>(null);
  // 보던 계층이 이 패킷에 없으면 가장 안쪽 계층을 보여 준다
  const layer = layers.find((l) => l.id === layerId) ?? layers[layers.length - 1];
  const at = layer?.fields[picked] ? picked : 0;
  const field: Field | undefined = layer?.fields[at];
  const shown = Math.min(data.length, HEX_LIMIT);
  // 다시 해석하거나 다른 패킷으로 넘어가면 예전 계층을 가리킬 수 있다
  const peek = hover && layers.includes(hover.layer) ? hover : null;

  // 계층이나 항목을 바꿀 때는 높이가 그대로이고, 다른 패킷으로 넘어갈 때만 달라진다
  useSmoothHeight(holdRef, String(packet.no));
  useLayoutEffect(() => {
    const from = before.current;
    before.current = null;
    if (!from) return;
    settle(fieldsRef.current!);
    slideFrom(fieldsRef.current!, from);
  }, [at]);

  if (!layer) return null;

  function open(next: Layer, index = 0) {
    // 같은 계층 안에서 옮길 때만 항목들이 제자리를 찾아 미끄러진다
    if (next === layer && index !== at) before.current = snapshot(fieldsRef.current!);
    onLayer(next.id);
    setPicked(index);
  }

  function spotAt(e: MouseEvent): Spot | null {
    const offset = Number((e.target as HTMLElement).dataset.o ?? -1);
    const owner = layers.findLast((l) => offset >= l.start && offset < l.end);
    return owner ? { layer: owner, index: fieldAt(owner, offset) } : null;
  }

  function pickByte(e: MouseEvent) {
    const spot = spotAt(e);
    if (spot) open(spot.layer, Math.max(spot.index, 0));
  }

  // 손가락으로 누를 때도 생기는 가짜 hover는 무시한다
  function point(e: PointerEvent, spot: Spot | null) {
    if (e.pointerType !== 'mouse') return;
    if (spot?.layer !== hover?.layer || spot?.index !== hover?.index) setHover(spot);
  }

  return (
    <section className={inline ? 'card packet inline' : 'card packet'} data-layer={layer.id} data-slide={inline ? `open-${packet.no}` : undefined}>
      {packet.truncated && <p className="packet-cut">{L.ui.truncated}</p>}
      <div className="layer-tabs" role="group" aria-label={L.home.layersPick}>
        {layers.map((l) => (
          <button key={l.id} data-layer={l.id} className={peek?.layer === l && l !== layer ? 'peek' : undefined} onClick={() => open(l)} aria-pressed={l === layer}>
            {l.name}
          </button>
        ))}
      </div>
      <div className="hold">
        <div className="fresh" key={`${packet.no}/${layer.id}`}>
          <LayerIntro layer={layer} />
        </div>
        {layers.map((l) => (
          <div key={l.id} className="hold-size" aria-hidden="true">
            <LayerIntro layer={l} />
          </div>
        ))}
      </div>
      <div className="packet-cols">
        <div className="hold" ref={holdRef}>
          <div data-slides ref={fieldsRef} onPointerLeave={(e) => point(e, null)}>
            <div className="fresh" key={`${packet.no}/${layer.id}`}>
              {layer.fields.map((f, i) => (
                <button
                  key={i}
                  className={peek?.layer === layer && peek.index === i ? 'field peek' : 'field'}
                  data-slide={i}
                  onClick={() => open(layer, i)}
                  onPointerEnter={(e) => point(e, { layer, index: i })}
                  aria-pressed={i === at}
                >
                  <span className="muted">{f.label}</span>
                  <span>{f.value}</span>
                  {i === at && (
                    <span className="field-why fresh">
                      <FieldHelp field={f} />
                    </span>
                  )}
                </button>
              ))}
            </div>
          </div>
          {layers.map((l) => (
            <FieldsSize key={l.id} layer={l} />
          ))}
        </div>
        <div>
          <p className="muted">
            {L.ui.rawBytes} · {shown < packet.origLen ? L.ui.bytesPart(packet.origLen, shown) : L.ui.bytesAll(packet.origLen)}
          </p>
          <ByteMap
            key={packet.no}
            data={data.subarray(0, shown)}
            layers={layers}
            layer={layer}
            at={field?.at}
            peek={peek ? { layer: peek.layer, at: peek.layer.fields[peek.index]?.at } : null}
            onClick={pickByte}
            onPoint={(e) => point(e, e.type === 'pointerleave' ? null : spotAt(e))}
          />
        </div>
      </div>
    </section>
  );
}

function LayerIntro({ layer }: { layer: Layer }) {
  const { ui } = useMessages();
  return (
    <>
      <p className="layer-line">
        <b>{layer.brief}</b>
        <span className="muted">
          {layer.osi} · {ui.bytes(layer.end - layer.start)}
        </span>
      </p>
      <p>{layer.role}</p>
    </>
  );
}

function FieldHelp({ field: { help, at } }: { field: Field }) {
  const { ui } = useMessages();
  return (
    <>
      {help} <span className="muted">({at ? ui.byteRange(at[0] + 1, at[1]) : ui.notInBytes})</span>
    </>
  );
}

/**
 * 보이지 않게 자리만 잡는다. 이 계층의 항목 전부에 가장 긴 설명 하나를 더한 높이다.
 * 모든 계층의 것을 한 칸에 겹쳐 두면, 무엇을 골라도 카드 높이가 가장 긴 계층에 맞춰져 있다.
 */
function FieldsSize({ layer }: { layer: Layer }) {
  return (
    <div className="hold-size" aria-hidden="true">
      {layer.fields.map((f, i) => (
        <div key={i} className="field">
          <span>{f.label}</span>
          <span>{f.value}</span>
        </div>
      ))}
      <div className="hold help">
        {layer.fields.map((f, i) => (
          <p key={i}>
            <FieldHelp field={f} />
          </p>
        ))}
      </div>
    </div>
  );
}

/** 실제 바이트. 고른 계층은 옅게, 고른 항목은 진하게, 마우스를 올린 항목은 그 중간으로 칠한다. */
function ByteMap(props: {
  data: Uint8Array;
  layers: Layer[];
  layer: Layer;
  at?: [number, number];
  peek: { layer: Layer; at?: [number, number] } | null;
  onClick: (e: MouseEvent) => void;
  onPoint: (e: PointerEvent) => void;
}) {
  const { data, layers, layer, at, peek, onClick, onPoint } = props;
  const { ui } = useMessages();
  const ref = useRef<HTMLDivElement>(null);
  const start = at?.[0] ?? layer.start;

  // 긴 패킷은 바이트 창 안에서 스크롤된다. 고른 부분이 가려져 있을 때만 그 줄로 옮긴다.
  useEffect(() => {
    const box = ref.current!;
    const row = [...box.querySelectorAll<HTMLElement>('[data-row]')].findLast((el) => Number(el.dataset.row) <= start);
    if (!row) return;
    const top = row.offsetTop - box.offsetTop;
    if (top < box.scrollTop || top + row.offsetHeight > box.scrollTop + box.clientHeight) box.scrollTop = top - 32;
  }, [start]);

  const owner = (offset: number) => layers.findLast((l) => offset >= l.start && offset < l.end);
  /** 고르지 않은 0만 16개 있는, 한 계층에 속한 줄 */
  const isEmpty = (o: number) =>
    o + 16 <= data.length && data.subarray(o, o + 16).every((b) => b === 0) && owner(o) === owner(o + 15) && !(at && at[0] < o + 16 && at[1] > o);

  const rows = [];
  for (let o = 0; o < data.length; ) {
    let end = o;
    while (isEmpty(end) && owner(end) === owner(o)) end += 16;
    if (end - o > 32) {
      rows.push(
        <div key={o} data-row={o}>
          <span className={`byte-zeros ${peek?.at && peek.at[0] < end && peek.at[1] > o ? 'peek' : owner(o) === layer ? 'in' : ''}`} data-o={o}>
            {ui.zeros(end - o)}
          </span>
        </div>,
      );
      o = end;
      continue;
    }
    const cells = Array.from(data.subarray(o, o + 16), (byte, i) => ({
      byte,
      props: {
        'data-o': o + i,
        // 다른 계층의 바이트를 가리킬 때는 그 계층의 색으로 칠한다
        'data-layer': inside(peek?.at, o + i) ? peek!.layer.id : undefined,
        className: inside(at, o + i) ? 'on' : inside(peek?.at, o + i) ? 'peek' : owner(o + i) === layer ? 'in' : undefined,
      },
    }));
    rows.push(
      <div key={o} data-row={o}>
        {cells.map(({ byte, props }) => (
          <span key={props['data-o']} {...props}>
            {hex(byte)}
          </span>
        ))}
        <span className="byte-text">
          {cells.map(({ byte, props }) => (
            <span key={props['data-o']} {...props}>
              {byte >= 32 && byte < 127 ? String.fromCharCode(byte) : '·'}
            </span>
          ))}
        </span>
      </div>,
    );
    o += 16;
  }
  return (
    <div className="byte-map mono" ref={ref} onClick={onClick} onPointerOver={onPoint} onPointerLeave={onPoint}>
      {rows}
    </div>
  );
}
