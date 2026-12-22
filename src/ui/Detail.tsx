import { useEffect, useRef, useState, type MouseEvent } from 'react';
import { hex } from '../core/bytes.ts';
import type { Field, Layer, LayerId, Packet } from '../core/types.ts';
import { useMessages } from './locale.ts';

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

/** 패킷 안쪽. 계층을 하나씩 골라 보고, 항목을 누르면 뜻과 그 바이트가, 바이트를 누르면 그 항목이 표시된다. */
export function PacketDetail({ packet, layerId, onLayer }: { packet: Packet; layerId: LayerId | null; onLayer: (id: LayerId) => void }) {
  const L = useMessages();
  const { layers, data } = packet;
  const [picked, setPicked] = useState(0);
  if (layers.length === 0) return null;
  // 보던 계층이 이 패킷에 없으면 가장 안쪽 계층을 보여 준다
  const layer = layers.find((l) => l.id === layerId) ?? layers[layers.length - 1];
  const field: Field | undefined = layer.fields[picked] ?? layer.fields[0];
  const shown = Math.min(data.length, HEX_LIMIT);

  function open(next: Layer, index = 0) {
    onLayer(next.id);
    setPicked(index);
  }

  function pickByte(e: MouseEvent) {
    const offset = Number((e.target as HTMLElement).dataset.o ?? -1);
    const owner = layers.findLast((l) => offset >= l.start && offset < l.end);
    if (owner) open(owner, Math.max(fieldAt(owner, offset), 0));
  }

  return (
    <section className="card packet" data-layer={layer.id}>
      {packet.truncated && <p className="packet-cut">{L.ui.truncated}</p>}
      <div className="layer-tabs" role="group" aria-label={L.home.layersPick}>
        {layers.map((l) => (
          <button key={l.id} data-layer={l.id} onClick={() => open(l)} aria-pressed={l === layer}>
            {l.name}
          </button>
        ))}
      </div>
      <p className="layer-line">
        <b>{layer.brief}</b>
        <span className="muted">
          {layer.osi} · {L.ui.bytes(layer.end - layer.start)}
        </span>
      </p>
      <p>{layer.role}</p>
      <div className="packet-cols">
        <div>
          {layer.fields.map((f, i) => (
            <button key={i} className="field" onClick={() => setPicked(i)} aria-pressed={f === field}>
              <span className="muted">{f.label}</span>
              <span>{f.value}</span>
              {f === field && (
                <span className="field-why">
                  {f.help} <span className="muted">({f.at ? L.ui.byteRange(f.at[0] + 1, f.at[1]) : L.ui.notInBytes})</span>
                </span>
              )}
            </button>
          ))}
        </div>
        <div>
          <p className="muted">
            {L.ui.rawBytes} · {shown < packet.origLen ? L.ui.bytesPart(packet.origLen, shown) : L.ui.bytesAll(packet.origLen)}
          </p>
          <ByteMap key={packet.no} data={data.subarray(0, shown)} layers={layers} layer={layer} at={field?.at} onClick={pickByte} />
        </div>
      </div>
    </section>
  );
}

/** 실제 바이트. 고른 계층만 옅게, 고른 항목은 진하게 칠한다. */
function ByteMap(props: { data: Uint8Array; layers: Layer[]; layer: Layer; at?: [number, number]; onClick: (e: MouseEvent) => void }) {
  const { data, layers, layer, at, onClick } = props;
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
          <span className={owner(o) === layer ? 'byte-zeros in' : 'byte-zeros'} data-o={o}>
            {ui.zeros(end - o)}
          </span>
        </div>,
      );
      o = end;
      continue;
    }
    const cells = Array.from(data.subarray(o, o + 16), (byte, i) => ({
      byte,
      props: { 'data-o': o + i, className: inside(at, o + i) ? 'on' : owner(o + i) === layer ? 'in' : undefined },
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
    <div className="byte-map mono" ref={ref} onClick={onClick}>
      {rows}
    </div>
  );
}
