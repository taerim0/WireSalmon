import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { encodeShare, flowCapture, SHARE_URL_LIMIT } from '../core/share.ts';
import type { RawPacket } from '../core/reader.ts';
import type { Flow, Packet } from '../core/types.ts';
import { copyFlowImage, drawFlow, ImageTooLong, saveFlowImage } from './exportFlow.ts';
import { useMessages } from './locale.ts';

/** 대화를 링크나 이미지로 내보낸다 */
export function ShareView({ flow, raws, names, limit, live }: { flow: Flow; raws: RawPacket[]; names: Map<string, string>; limit: number; live: boolean }) {
  return (
    <div className="share-view">
      <LinkCard flow={flow} raws={raws} live={live} />
      <ImageCard flow={flow} shown={flow.packets.slice(0, limit)} names={names} />
    </div>
  );
}

/** 실시간 캡처에서 패킷이 계속 와도 링크를 이보다 자주 새로 만들지 않는다 (ms) */
const REMAKE = 2000;

/** 대화 하나를 담은 링크를 만들어 복사하게 해 준다 */
function LinkCard({ flow, raws, live }: { flow: Flow; raws: RawPacket[]; live: boolean }) {
  const m = useMessages().share;
  const [headersOnly, setHeadersOnly] = useState(true);
  const [made, setMade] = useState({ link: '', headersOnly: true, count: 0, at: 0, failed: false });
  const [copy, setCopy] = useState<'idle' | 'done' | 'failed'>('idle');

  /** 지금 만들고 있는 링크. 나중에 시작한 것만 화면에 반영한다. */
  const making = useRef<{ headersOnly: boolean } | null>(null);
  const count = raws.length;
  const sameMode = made.headersOnly === headersOnly;
  const fresh = sameMode && made.count === count;

  async function make() {
    const mine = { headersOnly };
    making.current = mine;
    let link = '';
    try {
      const url = new URL(location.href);
      url.hash = new URLSearchParams({ capture: await encodeShare(flowCapture(flow.packets, raws, headersOnly), headersOnly) }).toString();
      link = url.href;
    } catch {
      // 빈 링크가 실패를 뜻한다
    }
    if (making.current === mine) {
      making.current = null;
      setMade({ link, headersOnly, count, at: performance.now(), failed: !link });
    }
    return link;
  }

  useEffect(() => {
    // 만드는 중이면 끝난 뒤에(made가 바뀌면) 다시 본다
    if (fresh || making.current?.headersOnly === headersOnly) return;
    const wait = sameMode && made.count ? made.at + REMAKE - performance.now() : 0;
    const timer = setTimeout(() => {
      setCopy('idle');
      void make();
    }, Math.max(0, wait));
    return () => clearTimeout(timer);
  }, [headersOnly, count, made]);

  // 고른 방식의 링크가 만들어지기 전에는, 앞서 만든 다른 방식의 링크를 내주지 않는다
  const link = sameMode ? made.link : '';
  const failed = sameMode && made.failed;
  const tooLong = link.length > SHARE_URL_LIMIT;

  async function copyLink() {
    try {
      // 그사이 패킷이 더 왔으면 새로 만들어서 복사한다
      const latest = fresh ? link : await make();
      // 만들지 못했거나 너무 길어졌으면 그 까닭이 화면에 나온다
      if (!latest || latest.length > SHARE_URL_LIMIT) return;
      await navigator.clipboard.writeText(latest);
      setCopy('done');
    } catch {
      setCopy('failed');
    }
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
            <button className="btn primary" onClick={() => void copyLink()} disabled={!link}>
              {copy === 'done' ? m.copied : m.copy}
            </button>
          </div>
          {failed && <p className="msg-warn">{m.failed}</p>}
          {link && (
            <p className="muted" aria-live="polite">
              {copy === 'failed' ? m.copyFailed : `${m.length(link.length)} ${m.trace}`}
            </p>
          )}
          {/* 캡처하는 동안에는 링크를 새로 만들 때마다 나왔다 사라지므로, 카드 높이가 바뀌지 않게 자리를 남겨 둔다 */}
          {link && (live || !fresh) && (
            <p className="muted" style={{ visibility: fresh ? 'hidden' : undefined }}>
              {m.outdated(made.count)}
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
  const [problem, setProblem] = useState<'imageTooLong' | 'imageFailed' | null>(null);
  const draw = () => drawFlow(flow, shown, names, L);
  const name = `wiresalmon-${flow.id}-${flow.app.toLowerCase()}.png`;
  async function saveImage() {
    setProblem(null);
    try {
      await saveFlowImage(draw(), name);
    } catch (e) {
      setProblem(e instanceof ImageTooLong ? 'imageTooLong' : 'imageFailed');
    }
  }
  async function copyImage() {
    setProblem(null);
    try {
      await copyFlowImage(draw());
      setCopy('done');
    } catch (e) {
      setCopy('failed');
      if (e instanceof ImageTooLong) setProblem('imageTooLong');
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
        <button className="btn primary" onClick={() => void saveImage()}>
          {L.ui.exportImage}
        </button>
        <button className="btn" onClick={() => void copyImage()}>
          {copy === 'done' ? L.ui.copied : copy === 'failed' ? L.ui.copyFailed : L.ui.copyImage}
        </button>
      </div>
      {problem && (
        <p className="msg-warn" role="alert">
          {m[problem]}
        </p>
      )}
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
      let canvas: HTMLCanvasElement;
      try {
        canvas = drawFlow(flow, packets, names, L, width);
      } catch {
        // 설명 한 줄이 터무니없이 긴 패킷이 있어도 화면 전체가 멈추지 않게, 미리 보기만 비운다
        el.replaceChildren();
        return;
      }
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
