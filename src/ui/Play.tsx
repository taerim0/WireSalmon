import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { endpointName } from '../core/describe.ts';
import { LOST_AT, playback, realTime, shortName, type Playback, type Trip } from '../core/playback.ts';
import type { Flow, Packet } from '../core/types.ts';
import type { Messages } from '../i18n/index.ts';
import { useMessages } from './locale.ts';

/** 실제보다 몇 배 느리게 재생할지. 첫 번째가 기본이다. */
const SLOWER = [600, 400, 200];
/** 기본 빠르기에서 패킷 하나가 건너가는 시간이 이 범위(ms)를 벗어나면 지켜볼 수 없으므로, 그 대화만 COMFORT에 맞춘 배율을 쓴다 */
const WATCHABLE = [500, 10000];
const COMFORT = 3000;

function speedsFor(oneWay: number): number[] {
  const crossing = oneWay * SLOWER[0];
  if (crossing >= WATCHABLE[0] && crossing <= WATCHABLE[1]) return SLOWER;
  return SLOWER.map((slower) => (slower * COMFORT) / crossing);
}

/** 동시에 날아가는 패킷이 겹치지 않게 나누는 줄. 높이는 style.css의 .play-air와 맞춘다. */
const LANES = 6;
/** rem */
const LANE = 1.875;

/** 재생 위치와 시각을 오갈 때 생기는 소수점 오차 (ms) */
const SLIP = 1e-6;

type State = 'waiting' | 'flying' | Trip['fate'];

function stateOf(trip: Trip, t: number, ended: boolean): State {
  if (ended) return trip.fate;
  if (trip.depart > t + SLIP) return 'waiting';
  const until = trip.fate === 'lost' ? trip.depart + (trip.arrive - trip.depart) * LOST_AT : trip.arrive;
  return t < until ? 'flying' : trip.fate;
}

/** 대화를 재생한다. 패킷이 두 상대 사이를 실제 시간 간격대로 오간다. */
export function PlayView({ flow, names, limit, start, meRight }: { flow: Flow; names: Map<string, string>; limit: number; start: Packet | null; /** 학습 샘플에서는 전체 흐름과 똑같이 내 컴퓨터를 오른쪽에 둔다 */ meRight: boolean }) {
  const L = useMessages();
  const m = L.play;
  const count = Math.min(flow.packets.length, limit);
  const play = useMemo(() => playback(flow, flow.packets.slice(0, count)), [flow, count]);
  const { trips } = play;
  const [at, setAt] = useState(() => {
    return trips.find((x) => x.packet === start)?.shown ?? 0;
  });
  // 똑같은 시각에 떠난 패킷들은 재생 위치로 구별할 수 없어서, 직접 고른 것은 따로 기억한다
  // 언어를 바꾸면 패킷 객체가 새로 만들어지므로 번호로 기억한다
  const [picked, setPicked] = useState<number | null>(start?.no ?? null);
  const speeds = speedsFor(play.oneWay);
  const [speed, setSpeed] = useState(0);
  const slower = speeds[speed];
  const [playing, setPlaying] = useState(false);

  const ended = at >= play.length;
  useEffect(() => {
    if (!playing) return;
    let last = performance.now();
    let frame = requestAnimationFrame(function step(now) {
      // 다른 탭에 갔다 오면 멈췄던 자리에서 이어 간다
      const by = Math.min(100, Math.max(0, now - last)) / slower;
      last = now;
      setAt((was) => Math.min(play.length, was + by));
      frame = requestAnimationFrame(step);
    });
    return () => cancelAnimationFrame(frame);
  }, [playing, slower, play]);
  useEffect(() => {
    if (ended) setPlaying(false);
  }, [ended]);

  const { t, idle } = realTime(play, at);
  let last = Math.max(0, trips.findLastIndex((x) => x.leaves <= at));
  if (picked !== null) last = Math.max(0, trips.findIndex((x) => x.packet.no === picked));
  const now = trips[last];
  const a = endpointName(flow.a, names);
  const b = endpointName(flow.b, names);

  const jump = useCallback((to: number) => {
    setPlaying(false);
    setPicked(null);
    setAt(to);
  }, []);
  const pick = useCallback((trip: Trip) => {
    jump(trip.shown);
    setPicked(trip.packet.no);
  }, [jump]);

  const flying = trips.flatMap((trip, i) => {
    if (ended || trip.leaves > at || trip.arrive <= t) return [];
    const way = (t - trip.depart) / (trip.arrive - trip.depart);
    const gone = trip.fate === 'lost' && way > LOST_AT;
    const along = gone ? LOST_AT : Math.max(0, way);
    const name = m.numbered(trip.packet.no.toLocaleString(L.tag), shortName(trip.packet, L));
    return [{ trip, gone, x: trip.fromA === meRight ? 1 - along : along, y: (i % LANES) * LANE + LANE / 2, text: gone ? m.vanished(name) : name }];
  });
  const quiet = ended ? m.ended : idle ? m.idle(duration(idle, L)) : flying.length ? '' : m.nothing;

  const sideA = <Side name={a} role={L.flow.initiator} isA play={play} t={t} />;
  const sideB = <Side name={b} role={L.flow.peer} isA={false} play={play} t={t} />;

  return (
    <div className="play-view">
      <section className="card play-card">
        <div className="play-title">
          <h2>{m.heading}</h2>
          <span className="muted">
            {L.ui.seconds((Math.max(0, t) / 1000).toFixed(3))} / {L.ui.seconds((realTime(play, play.length).t / 1000).toFixed(3))}
          </span>
        </div>
        <div className="play-stage">
          {meRight ? sideB : sideA}
          <div className="play-air" role="img" aria-label={flying.length ? m.onTheWay(flying.map((f) => f.text).join(', ')) : quiet}>
            {quiet && <span className="play-quiet">{quiet}</span>}
            {flying.map((f) => (
              <span key={f.trip.packet.no} className={`play-packet ${f.trip.fromA ? 'me' : 'peer'}${f.gone ? ' gone' : ''}`} style={{ left: `${9 + f.x * 82}%`, top: `${f.y}rem` }}>
                {f.text}
              </span>
            ))}
          </div>
          {meRight ? sideA : sideB}
        </div>
        <div className="play-now" aria-live={playing ? 'off' : 'polite'}>
          <p className="muted">{m.where(now.packet.no.toLocaleString(L.tag), now.fromA ? a : b, now.fromA ? b : a)}</p>
          <b>{now.packet.summary}</b>
        </div>
        <input id="play-at" type="range" min={0} max={1000} value={Math.round((at / play.length) * 1000)} onChange={(e) => jump((Number(e.target.value) / 1000) * play.length)} aria-label={m.position} />
        <Marks play={play} />
        <div className="play-controls">
          <button
            className="btn primary"
            onClick={() => {
              if (ended) setAt(0);
              setPicked(null);
              setPlaying(!playing);
            }}
          >
            {playing ? m.pause : ended ? m.again : m.play}
          </button>
          <button className="btn" onClick={() => pick(trips[last - 1])} disabled={last === 0}>
            {L.ui.prevPacket}
          </button>
          <button className="btn" onClick={() => (last < trips.length - 1 ? pick(trips[last + 1]) : jump(play.length))} disabled={ended}>
            {L.ui.nextPacket}
          </button>
          <span className="play-speeds" role="group" aria-label={m.speed}>
            {speeds.map((s, i) => (
              <button key={i} onClick={() => setSpeed(i)} aria-pressed={i === speed}>
                {pace(s, L)}
              </button>
            ))}
          </span>
        </div>
        <p className="muted">
          {play.rtt === null ? m.unmeasured : m.measured(play.near === 'a' ? a : b, L.timing.duration(play.rtt))}
          {count < flow.packets.length && ` ${m.cut(count.toLocaleString(L.tag))}`}
        </p>
      </section>
      <TripList play={play} flow={flow} t={t} ended={ended} current={now} meRight={meRight} onPick={pick} />
    </div>
  );
}

const duration = (ms: number, L: Messages) => L.timing.duration(ms);

/** 실제보다 몇 배 느린지. 9.7배 같은 어중간한 수는 다듬어서 말한다. */
function pace(slower: number, L: Messages): string {
  const by = slower >= 1 ? slower : 1 / slower;
  const unit = 10 ** Math.max(0, Math.floor(Math.log10(by)) - 1);
  const n = Math.round(by / unit) * unit;
  if (n <= 1) return L.play.realSpeed;
  return slower >= 1 ? L.play.slower(n.toLocaleString(L.tag)) : L.play.faster(n.toLocaleString(L.tag));
}

/** 한쪽 상대와, 그쪽이 마지막으로 보내고 받은 것 */
function Side({ name, role, isA, play, t }: { name: string; role: string; isA: boolean; play: Playback; t: number }) {
  const L = useMessages();
  const m = L.play;
  let sent: Trip | undefined;
  let got: Trip | undefined;
  let unsure = false;
  for (const trip of play.trips) {
    if (trip.depart > t + SLIP) break;
    if (trip.fromA === isA) sent = trip;
    else if (trip.arrive <= t && trip.fate === 'arrived') got = trip;
    else if (trip.fate === 'unknown') unsure = true;
  }
  const label = (trip?: Trip) => (trip ? shortName(trip.packet, L) : m.none);
  return (
    <div className={`play-side ${isA ? 'me' : 'peer'}`}>
      <h3>{name}</h3>
      <p className="muted">{role}</p>
      <dl>
        <dt className="muted">{m.lastSent}</dt>
        <dd>{label(sent)}</dd>
        <dt className="muted">{m.lastGot}</dt>
        <dd>{unsure ? m.unsure : label(got)}</dd>
      </dl>
    </div>
  );
}

/** 패킷이 떠난 자리를 재생 막대 아래에 표시한다 */
const Marks = memo(function Marks({ play }: { play: Playback }) {
  return (
    <div className="play-marks" aria-hidden="true">
      {play.trips.map((trip) => (
        <i key={trip.packet.no} className={trip.fromA ? 'me' : 'peer'} style={{ left: `${(trip.leaves / play.length) * 100}%` }} />
      ))}
    </div>
  );
});

function TripList({ play, flow, t, ended, current, meRight, onPick }: { play: Playback; flow: Flow; t: number; ended: boolean; current: Trip; meRight: boolean; onPick: (trip: Trip) => void }) {
  const L = useMessages();
  const list = useRef<HTMLElement>(null);
  const trips = useMemo(() => [...play.trips].sort((x, y) => x.packet.no - y.packet.no), [play]);

  // 지금 떠난 패킷의 줄이 가려져 있으면 목록 안에서만 옮긴다
  useLayoutEffect(() => {
    const el = list.current!;
    const row = el.querySelector<HTMLElement>(`[data-no='${current.packet.no}']`)!;
    const top = row.offsetTop;
    if (top < el.scrollTop) el.scrollTop = top - 8;
    else if (top + row.offsetHeight > el.scrollTop + el.clientHeight) el.scrollTop = top + row.offsetHeight - el.clientHeight + 8;
  }, [current]);

  return (
    <section className="card play-list" ref={list} aria-label={L.play.list}>
      {trips.map((trip) => (
        <TripRow key={trip.packet.no} trip={trip} time={L.ui.seconds((trip.packet.ts - flow.firstTs).toFixed(3))} state={stateOf(trip, t, ended)} toRight={trip.fromA !== meRight} onPick={onPick} />
      ))}
    </section>
  );
}

/** 재생하는 동안 상태가 바뀐 줄만 다시 그린다 */
const TripRow = memo(function TripRow({ trip, time, state, toRight, onPick }: { trip: Trip; time: string; state: State; toRight: boolean; onPick: (trip: Trip) => void }) {
  const L = useMessages();
  return (
    <button className={trip.fromA ? 'me' : 'peer'} data-no={trip.packet.no} data-state={state} onClick={() => onPick(trip)}>
      <span className="muted">{time}</span>
      <i aria-hidden="true">{toRight ? '→' : '←'}</i>
      <span>{trip.packet.summary}</span>
      <span className="muted">{L.play.states[state]}</span>
    </button>
  );
});
