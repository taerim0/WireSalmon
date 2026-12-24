// HTTP/1.x의 첫 줄과 헤더 줄을 읽고 설명하는 규칙. 패킷 해석과 메시지 잇기가 같은 규칙을 쓰도록 한곳에 둔다.
import type { Messages } from '../i18n/index.ts';
import type { Field } from './types.ts';

export const REQUEST_LINE = /^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) (\S+) HTTP\/1\.[01]$/;
export const STATUS_LINE = /^HTTP\/1\.[01] (\d{3}) ?(.*)$/;

/** "이름: 값" 줄들을 [이름, 값] 목록으로 바꾼다 */
export function headerLines(lines: string[]): [string, string][] {
  const headers: [string, string][] = [];
  for (const line of lines) {
    const i = line.indexOf(':');
    if (i > 0) headers.push([line.slice(0, i).trim(), line.slice(i + 1).trim()]);
  }
  return headers;
}

/** 주소창에 입력하기보다 페이지가 불러오는 파일의 경로 */
const PAGE_FILE = /\.(png|jpe?g|gif|svg|webp|ico|css|m?js|woff2?|ttf)(\?|$)/i;

/** 설명에 보여 줄 전체 주소. 만들 수 없거나 너무 길면 undefined */
function requestUrl(host: string | undefined, path: string): string | undefined {
  const url = /^http:\/\//i.test(path) ? path : host && path.startsWith('/') ? `http://${host}${path}` : undefined;
  return url && url.length <= 80 ? url : undefined;
}

/** 요청의 첫 줄에 적힌 [방식, 경로] */
export function requestFields(m: Messages['http'], method: string, path: string, host: string | undefined): [Field, Field] {
  const url = requestUrl(host, path);
  const help = method === 'GET' ? (PAGE_FILE.test(path) ? m.getFileHelp : m.getHelp(url)) : (m.methodHelp[method] ?? m.otherMethodHelp);
  return [
    { label: m.method, value: `${method} — ${m.methods[method] ?? method}`, help },
    { label: m.path, value: path, help: path === '/' ? m.rootHelp : m.pathHelp(url) },
  ];
}

/** 응답의 첫 줄에 적힌 상태 코드 */
export function statusField(m: Messages['http'], status: string, reason: string): Field {
  return { label: m.statusLabel, value: `${status} ${reason} — ${m.status[status] ?? m.statusClass(status[0])}`, help: m.statusHelp[status] ?? m.statusHelp[status[0]] };
}

/** 헤더 이름은 캡처에서 온 값이라 __proto__일 수도 있다. 사전에 직접 적어 둔 이름만 찾는다. */
export function headerHelp(m: Messages['http'], name: string): string {
  const key = name.toLowerCase();
  return Object.hasOwn(m.headerHelp, key) ? m.headerHelp[key] : m.otherHeaderHelp;
}
