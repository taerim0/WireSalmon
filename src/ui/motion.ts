// 화면이 바뀐 결과는 바로 그려 두고, 이전 모습에서 그 결과까지 움직여 보이기만 한다.
// 그래서 애니메이션을 꺼도, 도중에 다시 눌러도 마지막 화면은 항상 같다.
import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react';
import { flushSync } from 'react-dom';

const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
const EASE = 'cubic-bezier(0.3, 0, 0.1, 1)';

export const isMoving = (el: Element) => el.getAnimations().some((a) => a.playState === 'running');

export const stopMoving = (el: Element) => el.getAnimations().forEach((a) => a.cancel());

/** 사용자가 움직임을 줄이도록 설정했으면 아무것도 하지 않는다 */
export function move(el: Element, keyframes: Keyframe[], duration = 280): Animation | undefined {
  if (reduced.matches) return undefined;
  return el.animate(keyframes, { duration, easing: EASE });
}

/**
 * 화면을 넘긴다. 첫 화면, 샘플, 대화, 보기를 바꾸는 일은 모두 이것을 거쳐서 같은 모습으로 바뀐다.
 * already는 지금 화면이 이미 그 모습이라는 뜻이다. 그래도 기다리는 변경이 있으면 그 뒤에 이어서 반영한다.
 * 이전 화면이 물러나고 새 화면이 들어오는 모습은 style.css의 ::view-transition에 있다.
 */
export function turnPage(change: () => void, already = false) {
  // 앞선 전환이 아직 이전 화면을 찍는 중이면 거기에 합친다. 빠르게 연달아 눌러도 밀리지 않는다.
  if (waiting) {
    waiting.push(change);
    return;
  }
  if (already) return;
  if (reduced.matches || document.hidden || !document.startViewTransition) return change();
  const changes = (waiting = [change]);
  const transition = document.startViewTransition(() => {
    waiting = null;
    for (const apply of changes) flushSync(apply);
    // 새 화면이 통째로 들어오므로, 그 안의 조각이 따로 나타나는 효과는 끝낸 상태로 시작한다
    for (const a of document.getAnimations()) {
      const effect = a.effect as KeyframeEffect | null;
      if (!effect?.pseudoElement?.startsWith('::view-transition') && effect?.getTiming().iterations !== Infinity) a.finish();
    }
  });
  // 움직이는 도중에 다음 전환이 시작되면 이 전환은 건너뛴다. 화면은 이미 바뀌었으니 문제가 아니다.
  transition.ready.catch(() => {});
}

/** 아직 화면에 반영하지 않은 변경들 */
let waiting: (() => void)[] | null = null;

/** key가 바뀌어 내용이 달라지면 높이를 부드럽게 맞춰서, 아래 내용이 갑자기 튀지 않게 한다 */
export function useSmoothHeight(ref: RefObject<HTMLElement | null>, key: string) {
  const last = useRef<{ key: string; height: number } | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const before = last.current;
    const from = isMoving(el) ? el.offsetHeight : before?.height;
    if (before?.key !== key) stopMoving(el);
    const to = el.offsetHeight;
    if (before && before.key !== key && from !== undefined && from !== to) {
      move(el, [{ height: `${from}px`, overflow: 'hidden' }, { height: `${to}px`, overflow: 'hidden' }]);
    }
    if (before?.key !== key) last.current = { key, height: to };
  });
}

/** 이전 내용이 사라지는 시간 (ms). style.css의 --leave와 같아야 한다. */
const LEAVE = 150;

/**
 * 내용을 바꾸기 전에 이전 내용이 사라질 시간을 준다. [지금 그릴 값, 사라지는 중인지]를 돌려준다.
 * 사라지는 동안 key가 또 바뀌면 마지막 것으로 바로 넘어간다. scope가 바뀌면 기다리지 않고 곧바로 바꾼다.
 */
export function useLeaving<T>(value: T, key: string, scope = ''): [T, boolean] {
  const [shown, setShown] = useState({ key, scope });
  const kept = useRef(value);
  const latest = useRef({ key, scope });
  latest.current = { key, scope };
  const leaving = !reduced.matches && scope === shown.scope && key !== shown.key;
  if (!leaving) kept.current = value;
  const settled = leaving ? '' : key;

  useEffect(() => {
    if (!leaving) {
      setShown((now) => (now.key === key && now.scope === scope ? now : { key, scope }));
      return;
    }
    const timer = setTimeout(() => setShown(latest.current), LEAVE);
    return () => clearTimeout(timer);
  }, [leaving, settled, scope]);

  return [kept.current, leaving];
}

/**
 * 자리 옮기기. 바뀌기 전에 snapshot으로 data-slide가 붙은 것들의 자리를 적어 두고,
 * 바뀐 뒤에 slideFrom을 부르면 옛 자리에서 새 자리로 미끄러진다. 없어진 것은 있던 자리에서 흐려진다.
 */
export interface Snapshot {
  height: number;
  items: Map<string, { el: HTMLElement; rect: DOMRect; opacity: string }>;
}

/** root에 속한 것만. 펼친 패킷 안의 항목처럼 안쪽에 따로 data-slides가 있으면 그쪽이 맡는다. */
const slides = (root: HTMLElement) =>
  [...root.querySelectorAll<HTMLElement>('[data-slide]')].filter((el) => el.parentElement!.closest('[data-slides]') === root);

export function snapshot(root: HTMLElement): Snapshot {
  return { height: root.offsetHeight, items: new Map(slides(root).map((el) => [el.dataset.slide!, { el, rect: el.getBoundingClientRect(), opacity: getComputedStyle(el).opacity }])) };
}

/** 움직이던 것을 모두 마지막 자리에 놓는다. 새 자리를 재기 전에 부른다. */
export function settle(root: HTMLElement) {
  root.querySelectorAll('[data-ghost]').forEach((el) => el.remove());
  stopMoving(root);
  slides(root).forEach(stopMoving);
}

/** settle한 뒤에 부른다. root에는 data-slides가 있고 position이 relative여야 한다. */
export function slideFrom(root: HTMLElement, before: Snapshot) {
  if (reduced.matches) return;
  const now = new Map(slides(root).map((el) => [el, el.getBoundingClientRect()]));
  const { top, left } = root.getBoundingClientRect();
  const height = root.offsetHeight;
  const gone = new Map(before.items);

  const shift = (el: HTMLElement) => {
    const old = before.items.get(el.dataset.slide!);
    return old ? old.rect.top - now.get(el)!.top : 0;
  };
  const near = (y: number) => y > -400 && y < window.innerHeight + 400;
  for (const [el, rect] of now) {
    const old = gone.get(el.dataset.slide!);
    gone.delete(el.dataset.slide!);
    if (!old) {
      // 새로 생긴 것은 위에서부터 펼쳐진다. 원래 흐린 것도 있으니 끝 밝기는 적지 않고 스타일에 맡긴다.
      move(el, [{ opacity: 0, clipPath: 'inset(0 0 100% 0)' }, { clipPath: 'inset(0 0 0 0)' }]);
      continue;
    }
    // 바깥쪽이 함께 움직이는 만큼은 뺀다
    const outer = el.parentElement!.closest<HTMLElement>('[data-slide]');
    const by = shift(el) - (outer && now.has(outer) ? shift(outer) : 0);
    if (!near(rect.top) && !near(old.rect.top)) continue;
    if (Math.abs(by) > 0.5) move(el, [{ transform: `translateY(${by}px)` }, { transform: 'none' }]);
    // 앞뒤 패킷이 지금 패킷이 되는 것처럼 밝기가 달라지면 그것도 이어서 바뀐다
    if (old.opacity !== getComputedStyle(el).opacity) move(el, [{ opacity: old.opacity }, {}]);
  }
  // 줄어드는 동안 아래쪽 내용이 카드 밖에 떠 있지 않게 한다
  if (before.height > height) move(root, [{ height: `${before.height}px` }, { height: `${height}px` }]);

  for (const { el, rect, opacity } of gone.values()) {
    delete el.dataset.slide;
    el.dataset.ghost = '';
    el.inert = true;
    Object.assign(el.style, { position: 'absolute', margin: '0', top: `${rect.top - top}px`, left: `${rect.left - left}px`, width: `${rect.width}px` });
    root.prepend(el);
    const fade = move(el, [{ opacity }, { opacity: 0 }], LEAVE);
    el.style.opacity = '0';
    if (fade) fade.onfinish = fade.oncancel = () => el.remove();
  }
}
