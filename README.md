# <img src="public/icon.svg" alt="" width="36" align="top"> WireSalmon

**English** | [한국어](README.ko.md)

**Try it: <https://taerim0.github.io/WireSalmon/>** (sample and file viewing; live capture needs a local run)

Wireshark for humans — a learning-focused packet analyzer that groups packets into conversations and explains them in plain language.

Wireshark shows you one packet per line. A beginner wants to know *what just happened*. WireSalmon reads the same captures and answers that question first.

![Whole flow: a web page request drawn as speech bubbles, split into opening the connection, exchanging data and closing it](docs/images/flow.en.png)

## What it does

- **Conversations, not packet lines** — packets are grouped into exchanges such as "name lookup: example.com" or "encrypted web traffic: example.com".
- **Whole flow** — each conversation is drawn as speech bubbles between the two sides, with TCP split into opening the connection, exchanging data and closing it. Signal counts such as SYN 2 · ACK 10 sit on top; select one to light up just those packets. Select a packet and it opens in place. The conversation can also be saved or copied as a PNG diagram for notes.
- **Share as link** — one conversation can be packed into a link, so whoever opens it sees the same flow with nothing to install. Contents are left out by default; addresses, ports, times and TCP signals remain. Links over 8,000 characters are not offered, since messengers may cut them. The same tab saves the conversation as one picture.
- **Plain-language explanations** — `[SYN, ACK] Seq=0 Ack=1` becomes *"② connection accepted — 'sure, I'm ready too'"*.
- **Diagnosis** — each conversation says what went wrong and the usual causes: connection refused, no answer, an abrupt reset, resent data, a name that does not exist, a DNS server that stays silent, HTTP errors, unanswered pings. Conversations with problems are marked in the list, and captures with many conversations can be filtered down to them.
- **Where the time went** — a conversation is split into name lookup, connecting, encryption hello, waiting for the server and receiving the response, with the slow part pointed out.
- **HTTP messages** — for unencrypted HTTP, pieces that arrived in separate packets are joined into the original text of each request and response. Click the first line, a header, the blank line or the body to see what it means, or jump to the packet that carried it. Handles out-of-order and resent pieces, Content-Length and chunked bodies, and says so when a body is incomplete. Compressed bodies are not decoded.
- **All packets** — the whole capture as one table with the same columns as Wireshark (No., Time, Source, Destination, Protocol, Length, Info). Pick a row and each of its cells is explained below, then jump to that packet inside its conversation.
- **One at a time** — step through a conversation packet by packet, with the packets before and after it in view. In both views a packet opens into its Ethernet → IP → TCP → HTTP layers, one layer at a time, with fields explained using the value in that packet. Select a field to see the bytes it is written in, or a byte to see which field it belongs to; hovering previews the same link.

  ![One at a time: a packet with its neighbours, and its layer opened into fields beside the raw bytes](docs/images/packet.en.png)

- **Playback** — watch the packets of a conversation travel between the two sides at a slowed-down pace, pause, or step packet by packet. Packets that seem to have been lost vanish on the way. A capture only has the times seen from one place, so the times on the other side are estimated from the round trip.
- **Korean and English** — switch languages from the top bar at any time, even with a capture open. The choice is remembered, and the first visit follows the browser language.
- **Light and dark** — follows the system theme until you pick one from the top bar.
- **Three ways in** — built-in samples, `.pcap` / `.pcapng` files (drag and drop), or live capture.

Files are parsed inside the browser. Nothing is uploaded. See [Privacy](#privacy).

## Built-in samples

There are 26 samples, each a small capture about exactly one topic. They are listed in learning order and can be regrouped by layer. Opening one asks a question that you answer by clicking a packet; the explanation and the diagnosis appear once you have the answer. The selected sample is kept in the URL, so reloading or sharing the link opens the same sample. Browser back and forward move between samples; capture files and live captures are not restored.

| Step | Samples |
|---|---|
| Addresses | IP address assignment · MAC address lookup · Domain name lookup · DNS record types |
| Connections | Opening a connection · Closing a connection · UDP compared with TCP |
| Reliable delivery | Seq and ack numbers · Timeout retransmission · Fast retransmit · Flow control |
| Web | Request and response · Persistent connections · Cookies · Conditional requests · Starting encryption |
| Paths | Ping · Tracing a route · IP fragmentation |
| Troubleshooting | Unknown name · Silent DNS server · Connection refused · No reply to connect · Connection reset · Slow server · Error codes |

The samples are generated in code (`src/core/sample.ts`), and each one was checked against Wireshark's reading of the same packets.

## Supported protocols

Dissected in detail: Ethernet (VLAN), ARP, IPv4 (fragments are kept with their conversation), IPv6, ICMP (error notices join the conversation they are about), ICMPv6, TCP (retransmission, fast retransmit, duplicate ACK, out-of-order, keep-alive, zero window, window probe and update), UDP, DNS, mDNS, LLMNR, DHCP, HTTP/1.x, TLS (handshake messages and server name).

Other traffic is labelled by well-known port (SSH, NTP, SSDP, QUIC, …) without deeper decoding.

## Getting started

Requires Node.js 24.

```bash
npm install
npm run dev
```

Then open `http://localhost:5173` and pick a sample.

### Live capture

A browser cannot read a network card, so live capture goes through a small local helper that runs `dumpcap` and streams packets to the page over a WebSocket.

- Install [Wireshark](https://www.wireshark.org/) (on Windows, include Npcap). `dumpcap` ships with it.
- Run `npm run dev` on the machine you want to capture on. Live capture is unavailable on a statically hosted copy.
- If `dumpcap` is somewhere unusual, set `WIRESALMON_DUMPCAP` to its full path.

The capture socket only accepts connections from the same page on `localhost`. Capture stops automatically at 50,000 packets.

Tested on Windows 11. The helper also looks for `dumpcap` in the usual Linux and macOS locations, but those have not been tested yet.

## Privacy

Captures can hold passwords, cookies and internal addresses, so WireSalmon is built to keep them on your machine.

- **There is no backend.** The site is static files. Capture files are decoded by JavaScript in your browser, and live capture runs between your own computer and your own browser.
- **You can check it.** Open the developer tools, switch to the Network tab, then open a capture file. No request appears.
- **The browser enforces it.** The built site carries a Content Security Policy that forbids connections to any other host. Even if the code changed, requests carrying your data elsewhere (fetch, WebSocket, images, form posts) would be refused by the browser.

- **Share links stay out of servers, not out of sight.** A share link is made only when you ask for one, and its packets sit after the `#`, which browsers do not send to servers. But the link itself holds those packets, including IP and MAC addresses, and stays in the history of wherever you paste it.

Limits worth knowing:

- The policy is part of the built site (`npm run build`, `npm run preview`). The dev server (`npm run dev`) does not carry it, because its tooling needs inline scripts.
- A policy in the page cannot stop someone from hosting a modified copy. For captures that matter, run WireSalmon from your own checkout.

## Scripts

| Command | What it does |
|---|---|
| `npm run dev` | Dev server with the live capture helper |
| `npm run build` | Type-check and build the static site into `dist/` |
| `npm run preview` | Serve the built site, with the live capture helper |
| `npm test` | Run the core and capture server tests |

## Project layout

```
src/core/     capture reader (pcap, pcapng), dissectors, conversation grouping, diagnosis, timing, HTTP message joining, sample generator
src/i18n/     every sentence the app shows, one file per language
src/ui/       React screens
server/       live capture helper (dumpcap → WebSocket)
test/         core tests
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the commit conventions and for how to add a language.

## License

[MIT](LICENSE)
