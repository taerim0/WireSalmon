import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { flowTitle } from '../core/describe.ts';
import { findings, problemOf } from '../core/diagnose.ts';
import { CaptureError, CaptureReader } from '../core/reader.ts';
import { COURSE, sampleNames, SAMPLE_STEPS, SAMPLES } from '../core/sample.ts';
import { decodeShare } from '../core/share.ts';
import { Session } from '../core/session.ts';
import { httpConversation } from '../core/stream.ts';
import type { Flow } from '../core/types.ts';
import { LOCALE_NAMES, LOCALES, type Locale, type Messages } from '../i18n/index.ts';
import { Home } from './Home.tsx';
import { HttpMessages } from './Messages.tsx';
import { turnPage } from './motion.ts';
import { initialLocale, LocaleContext, saveLocale, useMessages } from './locale.ts';
import { useTheme, type Theme } from './theme.ts';
import { PacketTable } from './Table.tsx';
import { Question } from './Question.tsx';
import { PlayView } from './Play.tsx';
import { ShareView } from './Share.tsx';
import { FlowList, PAGE, StepView, Verdict, WholeFlow } from './views.tsx';

interface CaptureInterface {
  id: string;
  name: string;
  address: string | null;
}

/** 어디서 온 캡처인지. 언어를 바꿔도 다시 그릴 수 있게 문장이 아니라 재료로 들고 있는다. */
type Source = { kind: 'sample'; id: string } | { kind: 'file' | 'live'; name: string } | { kind: 'shared'; headersOnly: boolean };

type AppError = { key: 'format' | 'corrupt' | 'read' | 'shareBroken' | 'liveParse' | 'liveConnect' | 'dumpcapMissing' | 'liveLimit' } | { key: 'captureStopped'; detail: string };

/** 실시간 캡처가 브라우저를 멈추게 하지 않도록 두는 상한 */
const MAX_LIVE_PACKETS = 50000;

function errorText(error: AppError, L: Messages): string {
  if (error.key === 'captureStopped') return L.errors.captureStopped(error.detail);
  if (error.key === 'liveLimit') return L.errors.liveLimit(MAX_LIVE_PACKETS.toLocaleString(L.tag));
  return L.errors[error.key];
}

/** 대화가 이보다 많으면 목록에 검색과 필터를 둔다 */
const MANY_FLOWS = 10;

/** all은 전체 흐름, one은 하나씩 보기다 */
type Tab = 'all' | 'one' | 'play' | 'messages' | 'packets' | 'share';

/** 주소에는 다시 만들 수 있는 샘플 ID만 남긴다. 파일과 실시간 캡처는 저장하지 않는다. (공유 링크는 사용자가 직접 복사할 때만 만든다) */
function setSampleLocation(id: string | null) {
  const url = new URL(location.href);
  url.hash = id ? new URLSearchParams({ sample: id }).toString() : '';
  if (url.href !== location.href) history.pushState(null, '', url);
}

export function App() {
  const [locale, setLocale] = useState<Locale>(initialLocale);
  const L = LOCALES[locale];
  const [theme, toggleTheme] = useTheme();
  const sessionRef = useRef<Session | null>(null);
  const [version, setVersion] = useState(0);
  /** 몇 번째로 연 캡처인지. 대화 번호는 캡처마다 1부터라, 앞 캡처의 화면 상태가 남지 않게 구별한다. */
  const [opened, setOpened] = useState(0);
  const dirty = useRef(false);
  const [source, setSource] = useState<Source | null>(null);
  const [error, setError] = useState<AppError | null>(null);
  const [flowId, setFlowId] = useState<number | null>(null);
  const [packetNo, setPacketNo] = useState<number | null>(null);
  const [tab, setTab] = useState<Tab>('all');
  /** 전체 패킷 표에서 고른 줄 */
  const [rowNo, setRowNo] = useState<number | null>(null);
  /** "더 보기"로 늘린 패킷 수. 그 대화에만 적용된다. */
  const [extended, setExtended] = useState({ flow: -1, limit: PAGE });
  /** 학습 샘플의 질문에 답으로 누른 패킷과, 풀었는지 */
  const [pick, setPick] = useState<number | null>(null);
  const [solved, setSolved] = useState(false);
  const [query, setQuery] = useState('');
  const [appFilter, setAppFilter] = useState<string | null>(null);
  const [problemsOnly, setProblemsOnly] = useState(false);

  const [interfaces, setInterfaces] = useState<CaptureInterface[] | null>(null);
  const [iface, setIface] = useState('');
  const [running, setRunning] = useState(false);
  /** 멈춤을 누른 뒤 남은 패킷을 받고 있는지 */
  const [stopping, setStopping] = useState(false);
  const socket = useRef<WebSocket | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const openMenu = useRef<HTMLDivElement>(null);
  /** 공유 링크를 풀거나 파일을 읽는 동안 다른 캡처를 열면 늦게 끝난 결과를 버리기 위한 번호 */
  const loadRequest = useRef(0);
  /** 샘플을 보고 돌아왔을 때 첫 화면에서 보던 자리 */
  const homeScroll = useRef(0);

  useEffect(() => {
    fetch('/api/interfaces')
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((body: { interfaces: CaptureInterface[] }) => {
        setInterfaces(body.interfaces);
        setIface(body.interfaces[0]?.id ?? '');
      })
      .catch(() => setInterfaces(null));
  }, []);

  // 실시간 캡처 중에는 패킷마다 다시 그리지 않고 일정 간격으로 모아서 그린다
  useEffect(() => {
    const timer = setInterval(() => {
      if (!dirty.current) return;
      dirty.current = false;
      setVersion((v) => v + 1);
    }, 300);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => () => socket.current?.close(), []);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  function changeLocale(next: Locale) {
    saveLocale(next);
    setLocale(next);
    // 이미 열어 둔 캡처도 새 언어로 다시 해석한다
    sessionRef.current?.relocalize(LOCALES[next]);
    setVersion((v) => v + 1);
  }

  // 처음 열 때는 URL에 적힌 샘플이나 공유된 대화를 복원한다.
  useEffect(() => {
    restoreFromUrl();
  }, []);

  // 언어가 바뀐 뒤의 뒤로/앞으로 이동에도 새 언어로 샘플을 연다.
  useEffect(() => {
    const onHashChange = () => turnPage(restoreFromUrl);
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, [L]);

  function selectSample(sampleId: string) {
    turnPage(() => {
      if (loadSample(sampleId)) setSampleLocation(sampleId);
    });
  }

  function restoreFromUrl() {
    const params = new URLSearchParams(location.hash.slice(1));
    const shared = params.get('capture');
    if (shared) {
      void openShared(shared);
      return;
    }

    const sampleId = params.get('sample');
    if (!sampleId) {
      showWelcome();
      return;
    }

    const sampleLoaded = loadSample(sampleId);
    if (!sampleLoaded) showWelcome();
  }

  async function openShared(value: string) {
    const request = ++loadRequest.current;
    try {
      const { capture, headersOnly } = await decodeShare(value);
      if (request !== loadRequest.current) return;
      turnPage(() => loadBytes(capture, { kind: 'shared', headersOnly }));
    } catch {
      if (request !== loadRequest.current) return;
      showWelcome();
      setError({ key: 'shareBroken' });
    }
  }

  function showWelcome() {
    reset(null, null);
  }

  function goHome() {
    turnPage(() => {
      showWelcome();
      homeScroll.current = 0;
      window.scrollTo(0, 0);
      setSampleLocation(null);
    });
  }

  function loadSample(sampleId: string) {
    const sample = SAMPLES.find((sample) => sample.id === sampleId);
    if (!sample) return false;
    loadBytes(sample.build(L.sampleBodyLine), { kind: 'sample', id: sampleId });
    return true;
  }

  function reset(session: Session | null, from: Source | null) {
    loadRequest.current++;
    socket.current?.close();
    if (!sessionRef.current) homeScroll.current = window.scrollY;
    sessionRef.current = session;
    openMenu.current?.hidePopover();
    setSource(from);
    setError(null);
    setFlowId(null);
    setPacketNo(null);
    setRowNo(null);
    setTab('all');
    setPick(null);
    setSolved(false);
    setExtended({ flow: -1, limit: PAGE });
    setQuery('');
    setAppFilter(null);
    setProblemsOnly(false);
    setOpened((n) => n + 1);
    setVersion((v) => v + 1);

    if (from?.kind === 'file' || from?.kind === 'live') setSampleLocation(null);
  }

  function loadBytes(bytes: Uint8Array, from: Source) {
    const lesson = from.kind === 'sample' && COURSE.some((sample) => sample.id === from.id);
    const session = new Session(L, lesson ? (L) => sampleNames(L.quiz.names) : undefined);
    let failure: AppError | null = null;
    try {
      const reader = new CaptureReader();
      for (const raw of reader.push(bytes)) session.add(raw);
      reader.end();
    } catch (e) {
      failure = { key: e instanceof CaptureError ? e.code : 'read' };
    }
    if (failure && session.packets.length === 0) {
      setError(failure);
      return;
    }
    reset(session, from);
    setError(failure);
  }

  async function openFile(file: File | undefined) {
    if (!file) return;
    const request = ++loadRequest.current;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (request !== loadRequest.current) return;
      turnPage(() => loadBytes(bytes, { kind: 'file', name: file.name }));
    } catch {
      // 폴더를 끌어다 놓았거나, 너무 크거나, 그사이 지워진 파일
      if (request === loadRequest.current) setError({ key: 'read' });
    }
  }

  function startLive() {
    const target = interfaces?.find((i) => i.id === iface);
    if (!target) return;
    const session = new Session(L);
    const reader = new CaptureReader();
    reset(session, { kind: 'live', name: target.name });
    const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/capture?iface=${target.id}`);
    ws.binaryType = 'arraybuffer';
    socket.current = ws;
    setRunning(true);
    setStopping(false);
    ws.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        const message = JSON.parse(ev.data) as { error?: string; detail?: string };
        if (message.error === 'capture-stopped') setError({ key: 'captureStopped', detail: message.detail ?? '' });
        else if (message.error) setError({ key: 'dumpcapMissing' });
        return;
      }
      try {
        for (const raw of reader.push(new Uint8Array(ev.data as ArrayBuffer))) session.add(raw);
      } catch {
        setError({ key: 'liveParse' });
        ws.close();
      }
      dirty.current = true;
      if (session.packets.length >= MAX_LIVE_PACKETS) {
        setError({ key: 'liveLimit' });
        ws.close();
      }
    };
    ws.onerror = () => setError({ key: 'liveConnect' });
    ws.onclose = () => {
      if (socket.current === ws) {
        socket.current = null;
        setRunning(false);
      }
    };
  }

  /** 누르기 직전의 패킷은 아직 dumpcap에 모여 있을 수 있어서, 바로 끊지 않고 서버가 마저 보내고 끊게 한다 */
  function stopLive() {
    const ws = socket.current;
    if (!ws) return;
    if (ws.readyState !== WebSocket.OPEN) return ws.close();
    setStopping(true);
    ws.send('stop');
    // 서버가 끊어 주지 않더라도 멈춘다
    setTimeout(() => ws.close(), 3000);
  }

  /** 표나 메시지에서 고른 패킷을 그 대화 안에서 펼친다 */
  function openPacket(no: number, inFlow: number | null) {
    turnPage(() => {
      setFlowId(inFlow);
      setPacketNo(no);
      setTab('all');
    });
  }

  /** 전체 흐름에서 말풍선을 눌렀다. 질문이 남아 있으면 답으로 받고, 비교할 다른 패킷이 밀려나지 않게 펼치지는 않는다. */
  function pressPacket(no: number) {
    if (!asking) return setPacketNo(no === packet?.no ? null : no);
    setPick(no);
    setSolved(no === lesson!.answer);
    setPacketNo(null);
  }

  function revealAnswer() {
    const { answer } = lesson!;
    const inFlow = session!.packets[answer - 1].flowId!;
    turnPage(() => {
      setSolved(true);
      setPick(answer);
      setFlowId(inFlow);
      setPacketNo(null);
    });
  }

  function askAgain() {
    turnPage(() => {
      setSolved(false);
      setPick(null);
      setPacketNo(null);
      setFlowId(null);
    });
  }

  function showTab(next: Tab) {
    turnPage(() => {
      // 보던 패킷이 있으면 표에서도 그 줄부터 보여 준다
      if (next === 'packets' && packet) setRowNo(packet.no);
      setTab(next);
    }, next === view);
  }

  function showFlow(id: number) {
    turnPage(
      () => {
        setFlowId(id);
        setPacketNo(null);
        setTab((now) => (now === 'packets' ? 'all' : now));
      },
      id === flow?.id && !packet && tab !== 'packets',
    );
  }

  const session = sessionRef.current;
  /** 질문이 있는 학습 샘플. 내 파일, 실시간 캡처, 공유받은 대화, 예시 캡처에는 없다. */
  const lesson = source?.kind === 'sample' ? COURSE.find((sample) => sample.id === source.id) : undefined;
  /** 아직 풀지 않은 질문이 있다. 그동안은 진단처럼 답을 알려 주는 것을 가린다. */
  const asking = lesson !== undefined && !solved;
  const atHome = !session;

  useLayoutEffect(() => {
    window.scrollTo(0, atHome ? homeScroll.current : 0);
  }, [atHome]);

  const apps = useMemo(() => {
    const counts = new Map<string, number>();
    for (const flow of session?.flows ?? []) counts.set(flow.app, (counts.get(flow.app) ?? 0) + 1);
    // 실시간 캡처에서는 대화의 종류가 나중에 바뀌기도 한다. 고른 단추가 사라지면 필터를 끌 수 없다.
    if (appFilter && !counts.has(appFilter)) counts.set(appFilter, 0);
    return [...counts].sort((a, b) => b[1] - a[1]);
  }, [session, version, appFilter]);

  /** 문제가 있는 대화와 그 심각도 */
  const problems = useMemo(() => {
    const found = new Map<number, 'bad' | 'warn'>();
    if (!session || asking) return found;
    for (const flow of session.flows) {
      const problem = problemOf(findings(flow, session.names, L, session.lastTs));
      if (problem) found.set(flow.id, problem);
    }
    return found;
  }, [session, version, L, asking]);

  const flows = useMemo(() => {
    if (!session) return [];
    const q = query.trim().toLowerCase();
    const matches = (flow: Flow) =>
      (!problemsOnly || problems.has(flow.id)) &&
      (!appFilter || flow.app === appFilter) &&
      (!q || `${flow.app} ${flowTitle(flow, session.names, L)} ${flow.a.addr} ${flow.b.addr} ${flow.a.port ?? ''} ${flow.b.port ?? ''}`.toLowerCase().includes(q));
    return session.flows.filter(matches);
  }, [session, version, query, appFilter, problemsOnly, problems, L]);

  const packets = useMemo(() => {
    if (!session) return [];
    if (!query.trim() && !appFilter && !problemsOnly) return session.packets;
    const visible = new Set(flows.map((f) => f.id));
    return session.packets.filter((p) => visible.has(p.flowId!));
  }, [session, version, flows, query, appFilter, problemsOnly]);

  const flow = flows.find((f) => f.id === flowId) ?? flows[0] ?? null;
  // 상세에는 지금 보고 있는 대화의 패킷만 보여 준다. 대화나 필터를 바꾸면 이전 대화의 패킷이 남아 헷갈리기 때문이다.
  const picked = packetNo === null ? null : (session?.packets[packetNo - 1] ?? null);
  const packet = picked && picked.flowId === flow?.id ? picked : null;
  // 내용을 뺀 공유 링크처럼 읽을 메시지가 없으면 탭을 보이지 않는다
  const hasMessages = flow?.app === 'HTTP' && httpConversation(flow).exchanges.length > 0;
  const view = tab === 'messages' && !hasMessages ? 'all' : tab;
  // 다른 탭에서 고른 패킷이 뒤쪽에 있으면 거기까지 그린다
  const at = packet && flow ? flow.packets.indexOf(packet) + 1 : 0;
  const limit = Math.max(flow && extended.flow === flow.id ? extended.limit : PAGE, Math.ceil(at / PAGE) * PAGE);
  // 검색으로 고른 줄이 빠졌으면 첫 줄을 본다
  const row = packets.find((p) => p.no === rowNo) ?? packets[0];
  const manyFlows = (session?.flows.length ?? 0) > MANY_FLOWS;
  const count = (n: number) => n.toLocaleString(L.tag);

  return (
    <LocaleContext.Provider value={L}>
      <div
        className={atHome ? 'app at-home' : 'app'}
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          void openFile(e.dataTransfer.files[0]);
        }}
      >
        <header className="topbar">
          <button className="home" onClick={goHome} title={L.ui.goHome}>
            <img className="logo" src={`${import.meta.env.BASE_URL}icon.svg`} alt="" width={24} height={24} /> WireSalmon
          </button>
          <input ref={fileInput} type="file" accept=".pcap,.pcapng,.cap" hidden onChange={(e) => {
            const file = e.target.files?.[0];
            // 비워 두지 않으면 같은 파일을 다시 골랐을 때 change 이벤트가 오지 않는다
            e.target.value = '';
            void openFile(file);
          }} />
          {/* 첫 화면에는 같은 버튼이 본문에 있다 */}
          {source && (
            <>
              <CaptureInfo source={source} running={running} asking={asking} onOpen={selectSample} />
              {running && (
                <button className="btn danger" onClick={stopLive} disabled={stopping}>
                  {L.ui.liveStop}
                </button>
              )}
              <button className="btn" popoverTarget="open-menu">
                {L.ui.openOther}
              </button>
              <div id="open-menu" popover="auto" className="open-menu" ref={openMenu}>
                <select id="sample-menu" className="btn" value="" onChange={(e) => selectSample(e.target.value)} aria-label={L.ui.openSample}>
                  <option value="" disabled>
                    {L.ui.openSample}
                  </option>
                  {SAMPLE_STEPS.map((step) => (
                    <optgroup key={step} label={L.sampleSteps[step].name}>
                      {COURSE.filter((s) => s.step === step).map((s) => (
                        <option key={s.id} value={s.id}>
                          {L.samples[s.id].title}
                        </option>
                      ))}
                    </optgroup>
                  ))}
                </select>
                <button className="btn" onClick={() => fileInput.current?.click()}>
                  {L.ui.openFile}
                </button>
                {interfaces?.length ? (
                  <>
                    <select id="capture-interface" value={iface} onChange={(e) => setIface(e.target.value)} disabled={running} aria-label={L.ui.interfaceLabel}>
                      {interfaces.map((i) => (
                        <option key={i.id} value={i.id}>
                          {i.name}
                          {i.address ? ` (${i.address})` : ''}
                        </option>
                      ))}
                    </select>
                    <button className="btn" onClick={() => turnPage(startLive)} disabled={running}>
                      {L.ui.liveStart}
                    </button>
                  </>
                ) : (
                  <p className="muted">
                    {L.ui.liveUnavailable}. {L.ui.liveHint}
                  </p>
                )}
              </div>
            </>
          )}
          <button className="btn theme" onClick={toggleTheme} aria-label={theme === 'dark' ? L.ui.toLight : L.ui.toDark} title={theme === 'dark' ? L.ui.toLight : L.ui.toDark}>
            <ThemeIcon to={theme === 'dark' ? 'light' : 'dark'} />
          </button>
          <select id="language" className="language" value={locale} onChange={(e) => changeLocale(e.target.value as Locale)} aria-label={L.ui.language}>
            {(Object.keys(LOCALES) as Locale[]).map((code) => (
              <option key={code} value={code}>
                {LOCALE_NAMES[code]}
              </option>
            ))}
          </select>
        </header>

        {error && <div className="error">{errorText(error, L)}</div>}

        {!session ? (
          <Home onOpenFile={() => fileInput.current?.click()} live={{ interfaces, iface, onIface: setIface, onStart: () => turnPage(startLive) }} />
        ) : (
          <main className="panes">
            <aside className="card flows">
              {manyFlows && (
                <div className="filters">
                  <input id="flow-search" type="search" placeholder={L.ui.search} value={query} onChange={(e) => setQuery(e.target.value)} />
                  <div className="chips">
                    {(problems.size > 0 || problemsOnly) && (
                      <button className="chip problem" onClick={() => setProblemsOnly(!problemsOnly)} aria-pressed={problemsOnly}>
                        ! {L.ui.problems(problems.size)}
                      </button>
                    )}
                    {apps.map(([app, n]) => (
                      <button key={app} className="chip" onClick={() => setAppFilter(appFilter === app ? null : app)} aria-pressed={appFilter === app}>
                        {app} {n}
                      </button>
                    ))}
                  </div>
                </div>
              )}
              <FlowList
                flows={flows}
                names={session.names}
                t0={session.t0}
                problems={problems}
                selected={(view === 'packets' ? row?.flowId : flow?.id) ?? null}
                onSelect={showFlow}
              />
            </aside>

            <section className="center" key={opened}>
              <div className="card center-head">
                <div>
                  <h1>{view === 'packets' ? L.ui.allPackets : flow ? flowTitle(flow, session.names, L) : ''}</h1>
                  {view === 'packets' && <p className="muted">{L.row.intro(flows.length, packets.length, Math.max(0, session.lastTs - session.t0).toFixed(1))}</p>}
                  {flow && view !== 'packets' && <Verdict key={flow.id} hidden={asking} flow={flow} names={session.names} now={session.lastTs} />}
                </div>
                <div className="views" role="group" aria-label={L.ui.views}>
                  <span className="switch">
                    <button aria-pressed={view === 'all'} onClick={() => showTab('all')}>
                      {L.ui.viewAll}
                    </button>
                    <button aria-pressed={view === 'one'} onClick={() => showTab('one')}>
                      {L.ui.viewOne}
                    </button>
                  </span>
                  <button aria-pressed={view === 'play'} onClick={() => showTab('play')}>
                    {L.ui.tabPlay}
                  </button>
                  {hasMessages && (
                    <button aria-pressed={view === 'messages'} onClick={() => showTab('messages')}>
                      {L.ui.tabMessages}
                    </button>
                  )}
                  <button aria-pressed={view === 'packets'} onClick={() => showTab('packets')}>
                    {L.ui.tabPackets(count(packets.length))}
                  </button>
                  <button aria-pressed={view === 'share'} onClick={() => showTab('share')}>
                    {L.ui.tabShare}
                  </button>
                </div>
              </div>
              {lesson && view === 'all' && <Question id={lesson.id} pick={pick} solved={solved} onReveal={revealAnswer} onAgain={askAgain} />}
              {!flow ? (
                <p className="empty">{running && session.packets.length === 0 ? L.ui.waiting : L.ui.noMatch}</p>
              ) : view === 'packets' ? (
                <PacketTable
                  session={session}
                  packets={packets}
                  problems={problems}
                  selected={row.no}
                  onSelect={setRowNo}
                  onOpen={(p) => openPacket(p.no, p.flowId!)}
                />
              ) : view === 'play' ? (
                <PlayView key={flow.id} flow={flow} names={session.names} limit={limit} start={packet ?? null} meRight={lesson !== undefined} />
              ) : view === 'messages' ? (
                <HttpMessages key={flow.id} flow={flow} selected={packet?.no ?? null} onSelect={(no) => openPacket(no, flow.id)} />
              ) : view === 'share' ? (
                <ShareView key={flow.id} flow={flow} raws={session.rawsOf(flow)} names={session.names} limit={limit} live={running} />
              ) : (
                <div className="flow-view" key={`${flow.id}-${view}`}>
                  {view === 'one' ? (
                    <StepView flow={flow} names={session.names} selected={packet} onSelect={setPacketNo} />
                  ) : (
                    <WholeFlow
                      flow={flow}
                      names={session.names}
                      limit={limit}
                      onLimit={(next) => setExtended({ flow: flow.id, limit: next })}
                      selected={packet?.no ?? null}
                      onPress={pressPacket}
                      pick={lesson && pick !== null ? { no: pick, right: solved } : null}
                      hideQuiet={asking}
                    />
                  )}
                </div>
              )}
            </section>
          </main>
        )}
      </div>
    </LocaleContext.Provider>
  );
}

/** 지금 보는 캡처가 무엇인지. 샘플이면 앞뒤 샘플로 갈 수 있다. 학습 샘플의 설명은 답을 알려 주므로 질문을 풀고 나서 질문 카드에 나온다. */
function CaptureInfo({ source, running, asking, onOpen }: { source: Source; running: boolean; asking: boolean; onOpen: (id: string) => void }) {
  const L = useMessages();
  if (source.kind === 'shared') {
    return (
      <p className="capture-info">
        <b>{L.share.source}</b>
        <span className="muted">{source.headersOnly ? L.share.receivedHeaders : L.share.receivedFull}</span>
      </p>
    );
  }
  if (source.kind !== 'sample') {
    return (
      <p className="capture-info">
        {running && <span className="dot" />}
        <b>{source.kind === 'file' ? L.ui.sourceFile(source.name) : L.ui.sourceLive(source.name)}</b>
      </p>
    );
  }
  const { title, description } = L.samples[source.id];
  // 예시 캡처처럼 목록에 없는 샘플은 -1이라 다음이 첫 샘플이 된다
  const at = COURSE.findIndex((sample) => sample.id === source.id);
  const before = COURSE[at - 1];
  const after = COURSE[at + 1];
  return (
    <>
      <p className="capture-info">
        <b>{title}</b> <span className="muted">{at < 0 ? L.ui.exampleCapture : `${at + 1} / ${COURSE.length}`}</span>
        {at < 0 && <span className="muted">{description}</span>}
      </p>
      <button className="btn" onClick={() => onOpen(before.id)} disabled={!before}>
        {L.ui.prevSample}
      </button>
      <button className={asking ? 'btn' : 'btn primary'} onClick={() => onOpen(after.id)} disabled={!after}>
        {L.ui.nextSample}
      </button>
    </>
  );
}

/** 누르면 바뀔 테마를 나타내는 해 또는 달 */
function ThemeIcon({ to }: { to: Theme }) {
  return (
    <svg width={18} height={18} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden>
      {to === 'light' ? (
        <>
          <circle cx={12} cy={12} r={4} />
          <path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" />
        </>
      ) : (
        <path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" />
      )}
    </svg>
  );
}
