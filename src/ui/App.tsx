import { useEffect, useMemo, useRef, useState } from 'react';
import { flowTitle } from '../core/describe.ts';
import { findings, problemOf } from '../core/diagnose.ts';
import { CaptureError, CaptureReader } from '../core/reader.ts';
import { SAMPLE_GROUPS, SAMPLES } from '../core/sample.ts';
import { decodeShare } from '../core/share.ts';
import { Session } from '../core/session.ts';
import { httpConversation } from '../core/stream.ts';
import type { Flow } from '../core/types.ts';
import { LOCALE_NAMES, LOCALES, type Locale, type Messages } from '../i18n/index.ts';
import { PacketDetail } from './Detail.tsx';
import { HttpMessages } from './Messages.tsx';
import { initialLocale, LocaleContext, saveLocale, useMessages } from './locale.ts';
import { useTheme, type Theme } from './theme.ts';
import { FlowList, FlowView, PacketTable } from './views.tsx';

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

function sourceText(source: Source, L: Messages): string {
  if (source.kind === 'sample') return L.ui.sourceSample(L.samples[source.id]?.title ?? source.id);
  if (source.kind === 'shared') return L.share.source;
  return source.kind === 'file' ? L.ui.sourceFile(source.name) : L.ui.sourceLive(source.name);
}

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
  const dirty = useRef(false);
  const [source, setSource] = useState<Source | null>(null);
  const [error, setError] = useState<AppError | null>(null);
  const [flowId, setFlowId] = useState<number | null>(null);
  const [packetNo, setPacketNo] = useState<number | null>(null);
  const [tab, setTab] = useState<'flow' | 'messages' | 'packets'>('flow');
  const [query, setQuery] = useState('');
  const [appFilter, setAppFilter] = useState<string | null>(null);
  const [problemsOnly, setProblemsOnly] = useState(false);

  const [interfaces, setInterfaces] = useState<CaptureInterface[] | null>(null);
  const [iface, setIface] = useState('');
  const [running, setRunning] = useState(false);
  const socket = useRef<WebSocket | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  /** 공유 링크를 푸는 동안 다른 캡처를 열면 늦게 끝난 결과를 버리기 위한 번호 */
  const loadRequest = useRef(0);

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
    window.addEventListener('hashchange', restoreFromUrl);
    return () => window.removeEventListener('hashchange', restoreFromUrl);
  }, [L]);

  function selectSample(sampleId: string) {
    const sampleLoaded = loadSample(sampleId);
    if (!sampleLoaded) return;
    setSampleLocation(sampleId);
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
      loadBytes(capture, { kind: 'shared', headersOnly });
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
    showWelcome();
    setSampleLocation(null);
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
    sessionRef.current = session;
    setSource(from);
    setError(null);
    setFlowId(null);
    setPacketNo(null);
    setQuery('');
    setAppFilter(null);
    setProblemsOnly(false);
    setVersion((v) => v + 1);

    if (from?.kind === 'file' || from?.kind === 'live') setSampleLocation(null);
  }

  function loadBytes(bytes: Uint8Array, from: Source) {
    const session = new Session(L);
    let failure: AppError | null = null;
    try {
      for (const raw of new CaptureReader().push(bytes)) session.add(raw);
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
    if (file) loadBytes(new Uint8Array(await file.arrayBuffer()), { kind: 'file', name: file.name });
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

  const session = sessionRef.current;

  const apps = useMemo(() => {
    const counts = new Map<string, number>();
    for (const flow of session?.flows ?? []) counts.set(flow.app, (counts.get(flow.app) ?? 0) + 1);
    return [...counts].sort((a, b) => b[1] - a[1]);
  }, [session, version]);

  /** 문제가 있는 대화와 그 심각도 */
  const problems = useMemo(() => {
    const found = new Map<number, 'bad' | 'warn'>();
    if (!session) return found;
    for (const flow of session.flows) {
      const problem = problemOf(findings(flow, session.names, L, session.lastTs));
      if (problem) found.set(flow.id, problem);
    }
    return found;
  }, [session, version, L]);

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
  const view = tab === 'messages' && !hasMessages ? 'flow' : tab;
  const count = (n: number) => n.toLocaleString(L.tag);

  return (
    <LocaleContext.Provider value={L}>
      <div
        className="app"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => {
          e.preventDefault();
          void openFile(e.dataTransfer.files[0]);
        }}
      >
        <header className="topbar">
          <h1>
            <button className="home" onClick={goHome} title={L.ui.goHome}>
              <img className="logo" src={`${import.meta.env.BASE_URL}icon.svg`} alt="" width={24} height={24} /> WireSalmon
            </button>
          </h1>
          <select
            id="sample-menu"
            className="btn"
            value=""
            onChange={(e) => selectSample(e.target.value)}
            aria-label={L.ui.openSample}
          >
            <option value="" disabled>
              {L.ui.openSample}
            </option>
            {SAMPLE_GROUPS.map((group) => (
              <optgroup key={group} label={L.sampleGroups[group]}>
                {SAMPLES.filter((s) => s.group === group).map((s) => (
                  <option key={s.id} value={s.id}>
                    {L.samples[s.id]?.title ?? s.id}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
          <button className="btn" onClick={() => fileInput.current?.click()}>
            {L.ui.openFile}
          </button>
          <input ref={fileInput} type="file" accept=".pcap,.pcapng,.cap" hidden onChange={(e) => void openFile(e.target.files?.[0])} />
          <span className="live">
            <select id="capture-interface" value={iface} onChange={(e) => setIface(e.target.value)} disabled={!interfaces || running} aria-label={L.ui.interfaceLabel}>
              {interfaces ? (
                interfaces.map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.name}
                    {i.address ? ` (${i.address})` : ''}
                  </option>
                ))
              ) : (
                <option>{L.ui.liveUnavailable}</option>
              )}
            </select>
            {running ? (
              <button className="btn danger" onClick={() => socket.current?.close()}>
                {L.ui.liveStop}
              </button>
            ) : (
              <button className="btn primary" onClick={startLive} disabled={!interfaces?.length} title={interfaces ? '' : L.ui.liveHint}>
                {L.ui.liveStart}
              </button>
            )}
          </span>
          <span className="source">
            {running && <span className="dot" />}
            {source && sourceText(source, L)}
            {session ? ` · ${L.ui.counts(count(session.packets.length), count(session.flows.length))}` : ''}
          </span>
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
        {source?.kind === 'shared' && (
          <div className="sample-note">
            <b>{L.share.source}</b> {source.headersOnly ? L.share.receivedHeaders : L.share.receivedFull}
          </div>
        )}
        {source?.kind === 'sample' && L.samples[source.id] && (
          <div className="sample-note">
            <b>{L.ui.samplePoint}</b> {L.samples[source.id].description}
          </div>
        )}

        {!session ? (
          <Welcome onSample={selectSample} liveAvailable={!!interfaces?.length} />
        ) : (
          <main className="panes">
            <aside className="pane flows">
              <div className="filters">
                <input id="flow-search" type="search" placeholder={L.ui.search} value={query} onChange={(e) => setQuery(e.target.value)} />
                <div className="chips">
                  {problems.size > 0 && (
                    <button className={`chip problem ${problemsOnly ? 'on' : ''}`} onClick={() => setProblemsOnly(!problemsOnly)}>
                      ⚠ {L.ui.problems(problems.size)}
                    </button>
                  )}
                  {apps.map(([app, n]) => (
                    <button key={app} className={`chip ${appFilter === app ? 'on' : ''}`} onClick={() => setAppFilter(appFilter === app ? null : app)}>
                      {app} {n}
                    </button>
                  ))}
                </div>
              </div>
              <FlowList flows={flows} names={session.names} t0={session.t0} problems={problems} selected={flow?.id ?? null} onSelect={(id) => {
                  setFlowId(id);
                  if (tab === 'packets') setTab('flow');
                }}
              />
            </aside>

            <section className="pane center">
              <nav className="tabs">
                <button className={view === 'flow' ? 'on' : ''} onClick={() => setTab('flow')}>
                  {L.ui.tabFlow}
                </button>
                {hasMessages && (
                  <button className={view === 'messages' ? 'on' : ''} onClick={() => setTab('messages')}>
                    {L.ui.tabMessages}
                  </button>
                )}
                <button className={view === 'packets' ? 'on' : ''} onClick={() => setTab('packets')}>
                  {L.ui.tabPackets(count(packets.length))}
                </button>
              </nav>
              {view === 'messages' && flow ? (
                <HttpMessages flow={flow} selected={packet?.no ?? null} onSelect={setPacketNo} />
              ) : view === 'flow' ? (
                flow ? (
                  <FlowView key={flow.id} flow={flow} raws={session.rawsOf(flow)} names={session.names} now={session.lastTs} selected={packet?.no ?? null} onSelect={setPacketNo} />
                ) : (
                  <p className="empty">{running ? L.ui.waiting : L.ui.noMatch}</p>
                )
              ) : (
                <PacketTable packets={packets} t0={session.t0} selected={packet?.no ?? null} onSelect={(p) => (setPacketNo(p.no), setFlowId(p.flowId ?? null))} />
              )}
            </section>

            <aside className="pane detail">{packet ? <PacketDetail packet={packet} t0={session.t0} /> : <p className="empty">{L.ui.pickPacket}</p>}</aside>
          </main>
        )}
      </div>
    </LocaleContext.Provider>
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

function Welcome({ onSample, liveAvailable }: { onSample: (id: string) => void; liveAvailable: boolean }) {
  const L = useMessages();
  const { ui } = L;
  return (
    <div className="welcome">
      <h2>{ui.welcomeTitle}</h2>
      <p>{ui.welcomeIntro}</p>
      <p className="privacy">{ui.privacy}</p>
      <ol>
        <li>
          <b>{ui.step1Title}</b> — {ui.step1Body}
          {SAMPLE_GROUPS.map((group) => (
            <div key={group} className="sample-group">
              <h3>{L.sampleGroups[group]}</h3>
              <div className="sample-cards">
                {SAMPLES.filter((s) => s.group === group).map((s) => (
                  <button key={s.id} className="sample-card" onClick={() => onSample(s.id)}>
                    <b>{L.samples[s.id]?.title ?? s.id}</b>
                    <span className="muted">{L.samples[s.id]?.description}</span>
                  </button>
                ))}
              </div>
            </div>
          ))}
        </li>
        <li>
          <b>{ui.step2Title}</b> — {ui.step2Body}
        </li>
        <li>
          <b>{ui.step3Title}</b> — {liveAvailable ? ui.step3On : ui.step3Off}
        </li>
      </ol>
    </div>
  );
}
