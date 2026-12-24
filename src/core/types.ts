export type LayerId = 'eth' | 'arp' | 'ipv4' | 'ipv6' | 'icmp' | 'tcp' | 'udp' | 'dns' | 'dhcp' | 'http' | 'tls' | 'data';

export interface Field {
  label: string;
  value: string;
  help?: string;
  /** 이 값이 적힌 바이트의 [시작, 끝). 계산해서 만든 값에는 없다. */
  at?: [number, number];
}

/** 패킷을 이루는 계층 하나 */
export interface Layer {
  id: LayerId;
  name: string;
  /** 접어 두었을 때 보여 줄 한 줄 요약 */
  brief: string;
  osi: string;
  role: string;
  start: number;
  end: number;
  fields: Field[];
}

export interface TcpInfo {
  seq: number;
  ack: number;
  flags: number;
  /** 실제로 전송된 데이터 길이. 캡처가 패킷 앞부분만 저장했더라도 원래 길이다. */
  payloadLen: number;
  /** 그중 캡처 파일에 들어 있는 길이 */
  captured: number;
  /** 패킷 안에서 데이터가 시작하는 위치 */
  payloadStart: number;
  /** 받을 수 있다고 알린 양 (배율을 곱하기 전의 값) */
  window: number;
}

export type Stage = 'open' | 'data' | 'close';

/** 진단과 시간 분해에 쓰는, 언어와 무관한 패킷 정보 */
export interface PacketInfo {
  dns?: { id: number; response: boolean; rcode: number; answers: number };
  http?: { method?: string; path?: string; status?: number; reason?: string };
  tlsHello?: 'client' | 'server';
  tlsAlert?: { fatal: boolean; code: number };
  /**
   * ping: 핑 요청과 응답을 짝짓는 "식별 번호:순서 번호". 순서 번호는 핑을 새로 실행하면 처음부터 다시 센다.
   * aboutPing: 오류 알림일 때, 그 알림이 가리키는 핑 요청의 ping
   */
  icmp?: { type: number; code: number; v6: boolean; echo?: 'request' | 'reply'; ping?: string; aboutPing?: string };
  arp?: 'request' | 'reply';
  dhcp?: number;
}

export interface Packet {
  no: number;
  ts: number;
  origLen: number;
  data: Uint8Array;
  layers: Layer[];
  src: string;
  dst: string;
  srcPort?: number;
  dstPort?: number;
  /** 표에 보여 줄 대표 프로토콜 */
  proto: string;
  /** 한국어 한 줄 설명 */
  summary: string;
  flowKey: string;
  tcp?: TcpInfo;
  /** 대화 종류를 결정하는 응용 프로토콜 (DNS, HTTP, HTTPS …) */
  appLabel?: string;
  host?: string;
  /** 이 패킷에서 알게 된 IP → 이름 */
  names?: [string, string][];
  /** 주소만으로 방향을 알 수 없을 때(DHCP 등) 해석기가 직접 지정 */
  fromClient?: boolean;
  /** 오류 알림일 때, 문제가 된 원래 패킷의 종류와 양 끝. 알림으로 대화가 시작되면 이것으로 끝점을 정한다. */
  about?: { proto: string; src: string; dst: string; srcPort?: number; dstPort?: number };
  truncated?: boolean;
  info?: PacketInfo;
  flowId?: number;
  fromA?: boolean;
  stage?: Stage;
  /** 앞서 보낸 것을 다시 보낸 패킷 */
  resent?: boolean;
}

export interface Endpoint {
  addr: string;
  port?: number;
  label?: string;
  /** 대화가 시작될 때 알고 있던 이름. 같은 주소를 여러 사이트가 쓰기 때문에 그 시점의 이름을 붙잡아 둔다. */
  name?: string;
}

export interface TcpState {
  syn: boolean;
  /** 연결 요청을 보낸 쪽이 a인지 */
  synFromA?: boolean;
  synAck: boolean;
  established: boolean;
  fin: { a: boolean; b: boolean };
  rst: boolean;
  isn: { a?: number; b?: number };
  maxEnd: { a?: number; b?: number };
  /** maxEnd를 마지막으로 늘린 패킷의 시각 */
  maxEndTs: { a?: number; b?: number };
  dataBytes: number;
  retransmits: number;
  outOfOrder: number;
  /** 방향별로 마지막에 알린 확인 번호와, 같은 번호를 연달아 몇 번 더 보냈는지 */
  lastAck: { a?: number; b?: number };
  dupAcks: { a: number; b: number };
  /** 방향별로 마지막에 알린 창 크기 */
  window: { a?: number; b?: number };
  zeroWindows: number;
}

/** 두 상대가 주고받은 패킷 묶음 (하나의 "대화") */
export interface Flow {
  id: number;
  key: string;
  app: string;
  a: Endpoint;
  b: Endpoint;
  packets: Packet[];
  bytes: number;
  host?: string;
  firstTs: number;
  lastTs: number;
  tcp?: TcpState;
  /** 이 대화 직전에 상대 주소를 알아낸 DNS 조회 */
  lookup?: { name: string; ms: number; flowId: number };
}
