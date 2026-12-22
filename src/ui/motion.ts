// 화면이 바뀐 결과는 바로 그려 두고, 이전 모습에서 그 결과까지 움직여 보이기만 한다.
// 그래서 애니메이션을 꺼도, 도중에 다시 눌러도 마지막 화면은 항상 같다.
import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from 'react';

const reduced = window.matchMedia('(prefers-reduced-motion: reduce)');
const EASE = 'cubic-bezier(0.3, 0, 0.1, 1)';

export const isMoving = (el: Element) => el.getAnimations().some((a) => a.playState === 'running');

export const stopMoving = (el: Element) => el.getAnimations().forEach((a) => a.cancel());

/** 사용자가 움직임을 줄이도록 설정했으면 아무것도 하지 않는다 */
export function move(el: Element, keyframes: Keyframe[], duration = 280): Animation | undefined {
  if (reduced.matches) return undefined;
  return el.animate(keyframes, { duration, easing: EASE });
}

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
