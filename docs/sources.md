# pcapkit sources: the specification spine

Written 2026-12-05 (M0 start). **In primarysource** means a tool of the `primarysource` MCP server serves it, with a
ref (the RFC series: `rfc_*`); status and counts below were read through `rfc_info` on this date. **Not in any corpus**
means searched and absent; the entry says where the primary text lives. **Web-read** means reached only through a
summarising fetch or search snippet, so it is a lead, not verified text. **Unverified** is the state of everything
this project knows about a format only from memory or from a secondary mention: the plan and the matrix deliberately
state **no** byte layout, magic number, block type, option code, link-type value or EtherType from such a source
(`ROADMAP.md`, rows `src.*`). Nothing here quotes a specification.

## How the catalog was reached

- `rfc_search` (documents scope, obsolete included) for "pcapng packet capture file format": **no document**. A sections
  search for "libpcap pcap savefile link-layer header type" returned only unrelated RFCs (link-layer address options,
  neighbour discovery). So neither pcap nor pcapng is an RFC in the corpus, and a search of RFC text is not a way to read them.
- `rfc_info` and `rfc_outline` for RFC 791, 8200, 768, 9293, 894, 1042, 1071, 9868 and 9673 (status, update graph,
  errata counts, section numbers).
- `openspecs_search` for ETL, Event Tracing for Windows, NDIS packet capture and pktmon: **no hit on a file-format
  document**. The hits were the `EVENT_HEADER_FLAG_*` flag table in MS-DTYP 2.3.2, unrelated trace settings in MS-TSTS and
  example captures inside MS-RDPEUDP and MS-RDPERP (a packet dump in an RDP spec is not a capture-format spec).
- The sibling project `D:\code\pxekit`: `PLAN.md`, `ROADMAP.md` (rows `hv.fixtures`, `hv.arch-observed`,
  owner decision D7), `docs/research/hyperv-network-boot.md` section 4.4 (capture steps), and, read only, branch
  `fixtures` at `D:\temp\claude\pxe-fix` (commit 128ebb0): crate `pxekit-fixtures`, a plain-text fixture format with
  `time_us`, endpoints, protocol and a `Provenance` of real or synthetic, parsed and written with `std` only. That format
  is pxekit's; `pcapkit` supplies what it stores and does not depend on it (`PLAN.md` boundaries, owner decision D8).

## RFCs (in primarysource)

| Source | Used for | State |
|---|---|---|
| RFC 791 (STD 5) Internet Protocol | `ip4.*` | Current Internet Standard, 1981-09; updated by RFC 1349, 2474, 6864; **9 verified errata** (read at `src.errata`) |
| RFC 8200 (STD 86) IPv6 | `ip6.*`, `udp.header`, `csum.verify` | Current; obsoletes RFC 2460; updated by **RFC 9673** (hop-by-hop processing); 2 verified errata. Sections 3, 4, 4.1 to 4.7, 8.1 per the outline |
| RFC 9293 (STD 7) TCP | `tcp.*` | Current; **obsoletes RFC 793** (and 879, 2873, 6093, 6429, 6528, 6691); 4 verified errata. 3.1 header, 3.2 options, 3.4 sequence numbers, 3.8 data communication |
| RFC 768 (STD 6) UDP | `udp.header` | Current; updated by **RFC 9868** (UDP transport options in the surplus area after the UDP data); no errata as of 2026-10-29. The text has no numbered sections |
| RFC 9868 Transport Options for UDP | `udp.header` surplus area | Proposed Standard, 2025-10; only the surplus-area definition is used, to report `trailer`, never to parse options in v1 |
| RFC 894 (STD 41) IP over Ethernet | `link.ethernet` | Current; 2 verified errata; the text has no numbered sections |
| RFC 1042 (STD 43) IP over IEEE 802 | `link.unsupported` | Current; obsoletes RFC 948; 1 verified erratum; reported, not decoded in v1 |
| RFC 1071 Computing the Internet checksum | `csum.verify` | Informational, not a standard; updated by RFC 1141; 3 verified errata |
| RFC 7133 Appendix A, RFC 6325 4.1.1 | none | Appear in search results for 802.1Q; they are other protocols' use of a tag and are **not** a source for the tag format |

## Capture formats (not in any corpus; unverified)

| Source | Used for | Where to find the primary text | State |
|---|---|---|---|
| pcap (classic savefile) format | `pcap.*` | The IETF draft for the libpcap file format, maintained in the IETF datatracker and on the `ietf-wg-opsawg` GitHub organisation; the pcap project's own documentation of the format | **Unverified.** Not in the RFC corpus; no document of that name exists in it as of the search above. Owner decision D7 |
| pcapng format | `ng.*` | The IETF draft for pcapng from the same working group, with the block-type and option-code registries it defines (to be re-read raw for the registry state) | **Unverified.** Not in the RFC corpus. If the draft has since been published as an RFC the library has not synced it (`rfc_info` on the number once known) |
| Link-layer header type registry | `pcap.linktype`, `link.unsupported` | The registry kept by the tcpdump / libpcap project; the same numbers are used by both formats | **Unverified**, the table is large and changes; read raw and record its date (`src.linktypes`) |
| Ethernet II framing | `link.ethernet` | IEEE 802.3 (the standard), and RFC 894 for the IP encapsulation, which is in primarysource | The IEEE text is **not in any corpus** and is generally paywalled or behind a free-after-publication programme; read RFC 894 meanwhile |
| 802.1Q VLAN tag | `link.vlan` | IEEE 802.1Q | **Not in any corpus**; RFCs mention the tag but are not its source |
| EtherType values | `link.ethernet`, `link.vlan` | The IEEE EtherType registry, with the IANA Ethernet Numbers page as a convenience copy | **Unverified**; the values for IPv4, IPv6, ARP and VLAN are not written anywhere in this repository until read |
| IP protocol numbers | `ip4.header`, `ip6.ext` | The IANA protocol numbers registry | **Not read**; re-read raw (`src.recheck`) |

## Windows capture path (partly web-read)

| Source | Used for | State |
|---|---|---|
| Microsoft Learn `pktmon` and `pktmon-syntax` | `hv.capture.howto`, `hv.capture.pktmon` | **Web-read** in pxekit's research document (S22): `pktmon` is in-box on current Windows 10 and Windows Server 2019 and later, filters by port, MAC and IP, `start -c --comp nics`, `stop`, and converts to a pcapng; the exact conversion verb is unconfirmed there (run `pktmon help` on the host). Re-read raw (`src.pktmon`) |
| ETL (Event Tracing for Windows log) file layout | `etl.parse` | **Not in `openspecs`** (searched). No primary document found; reverse engineering is out of scope. The pcapng that `pktmon` writes is the supported input (owner decision D2) |
| Microsoft-specific blocks and options inside a `pktmon`-written pcapng | `hv.capture.pktmon` | **Unknown until a real file is read.** Nothing about them is assumed |
| Hyper-V network adapter and switch behaviour | `hv.capture.howto` | pxekit's research document `docs/research/hyperv-network-boot.md` section 3 and 4.4; it is that project's source, cited second-hand here |

## Facts this file refuses to record

pcap and pcapng magic numbers, header and block sizes, byte-order marks, option codes, block-type values, the
default timestamp resolution, link-type numbers (including Ethernet's), EtherTypes (IPv4, IPv6, VLAN) and the tag layout of
802.1Q. All are required by rows and all are read from the sources above when `src.*` closes; none is taken from
memory, and a reviewer should treat any such number appearing in this repository before then as a defect.
