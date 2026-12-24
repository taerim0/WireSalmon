import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { encodeShare, flowCapture, SHARE_URL_LIMIT } from '../core/share.ts';
import type { RawPacket } from '../core/reader.ts';
import type { Flow, Packet } from '../core/types.ts';
import { copyFlowImage, drawFlow, saveFlowImage } from './exportFlow.ts';
import { useMessages } from './locale.ts';

/** 대화를 링크나 이미지로 내보낸다 */
export function ShareView({ flow, raws, names, limit }: { flow: Flow; raws: RawPacket[]; names: Map<string, string>; limit: number }) {
  return (
    <div className="share-view">
      <LinkCard flow={flow} raws={raws} />
      <ImageCard flow={flow} shown={flow.packets.slice(0, limit)} names={names} />
    </div>
  );
}

/** 대화 하나를 담은 링크를 만들어 복사하게 해 준다 */
function LinkCard({ flow, raws }: { flow: Flow; raws: RawPacket[] }) {
  const m = useMessages().share;
  const [headersOnly, setHeadersOnly] = useState(true);
  const [made, setMade] = useState({ link: '', headersOnly: true, failed: false });
  const [copy, setCopy] = useState<'idle' | 'done' | 'failed'>('idle');

  useEffect(() => {
    let current = true;
    setCopy('idle');
    encodeShare(flowCapture(flow.packets, raws, headersOnly), headersOnly).then((value) => {
      if (!current) return;
      const url = new URL(location.href);
      url.hash = new URLSearchParams({ capture: value }).toString();
      setMade({ link: url.href, headersOnly, failed: false });
    }).catch(() => {
      if (current) setMade({ link: '', headersOnly, failed: true });
    });
    return () => {
      current = false;
    };
  }, [flow, headersOnly]);

  // 고른 방식의 링크가 만들어지기 전에는, 앞서 만든 다른 방식의 링크를 내주지 않는다
  const link = made.headersOnly === headersOnly ? made.link : '';
  const failed = made.headersOnly === headersOnly && made.failed;
  const tooLong = link.length > SHARE_URL_LIMIT;

  function copyLink() {
    navigator.clipboard.writeText(link).then(
      () => setCopy('done'),
      () => setCopy('failed'),
    );
  }

  return (
    <section className="share-card">
      <div>
        <h2>{m.link}</h2>
        <p className="muted">{m.linkHelp}</p>
      </div>
      <label className="share-option">
        <input id="share-headers" type="radio" name="share-mode" checked={headersOnly} onChange={() => setHeadersOnly(true)} />
        <span>
          <b>{m.headers}</b>
          {m.headersHelp}
        </span>
      </label>
      <label className="share-option">
        <input id="share-full" type="radio" name="share-mode" checked={!headersOnly} onChange={() => setHeadersOnly(false)} />
        <span>
          <b>{m.full}</b>
          {m.fullHelp}
        </span>
      </label>
      <p className="muted">{m.addresses}</p>
      {tooLong ? (
        <p className="msg-warn">{m.tooLong(link.length, SHARE_URL_LIMIT)}</p>
      ) : (
        <>
          <div className="share-link">
            <input id="share-url" className="mono" readOnly value={link} onFocus={(e) => e.target.select()} aria-label={m.url} />
            <button className="btn primary" onClick={copyLink} disabled={!link}>
              {copy === 'done' ? m.copied : m.copy}
            </button>
          </div>
          {failed && <p className="msg-warn">{m.failed}</p>}
          {link && (
            <p className="muted" aria-live="polite">
              {copy === 'failed' ? m.copyFailed : `${m.length(link.length)} ${m.trace}`}
            </p>
          )}
        </>
      )}
    </section>
  );
}

/** 대화 흐름을 그림 한 장으로 저장하거나 복사한다 */
function ImageCard({ flow, shown, names }: { flow: Flow; shown: Packet[]; names: Map<string, string> }) {
  const L = useMessages();
  const m = L.share;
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
    <section className="share-card">
      <div>
        <h2>{m.image}</h2>
        <p className="muted">{m.imageHelp}</p>
      </div>
      <Preview flow={flow} shown={shown} names={names} />
      <div className="share-actions">
        <button className="btn primary" onClick={() => void saveFlowImage(draw(), name)}>
          {L.ui.exportImage}
        </button>
        <button className="btn" onClick={() => void copyImage()}>
          {copy === 'done' ? L.ui.copied : copy === 'failed' ? L.ui.copyFailed : L.ui.copyImage}
        </button>
      </div>
      <p className="muted">{m.imageHolds}</p>
    </section>
  );
}

/** 미리 보기에 그릴 패킷 수. 상자(style.css의 .share-preview)를 채우고 남을 만큼이면 된다. */
const PREVIEW = 10;

/** 저장될 그림의 앞부분. 글자를 읽을 수 있도록 카드 폭에 맞춰 줄을 나눠 그린다. */
function Preview({ flow, shown, names }: { flow: Flow; shown: Packet[]; names: Map<string, string> }) {
  const L = useMessages();
  const box = useRef<HTMLDivElement>(null);
  const packets = shown.slice(0, PREVIEW);

  useLayoutEffect(() => {
    const el = box.current!;
    let width = 0;
    const draw = () => {
      width = el.clientWidth;
      if (!width) return;
      const canvas = drawFlow(flow, packets, names, L, width);
      canvas.style.width = `${width}px`;
      el.replaceChildren(canvas);
      el.dataset.cut = String(el.scrollHeight > el.clientHeight);
    };
    draw();
    // 그림의 색은 그릴 때 정해지므로, 테마가 바뀌면 다시 그린다
    const resized = new ResizeObserver(() => el.clientWidth !== width && draw());
    resized.observe(el);
    const themed = new MutationObserver(draw);
    themed.observe(document.documentElement, { attributeFilter: ['data-theme'] });
    const system = window.matchMedia('(prefers-color-scheme: dark)');
    system.addEventListener('change', draw);
    return () => {
      resized.disconnect();
      themed.disconnect();
      system.removeEventListener('change', draw);
    };
  }, [flow, packets.length, names, L]);

  return <div className="share-preview" ref={box} role="img" aria-label={L.share.preview} />;
}
