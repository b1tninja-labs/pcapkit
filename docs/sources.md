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
| RFC 791 (STD 5) Internet Protocol | `ip4.*` | Current Internet Standard, 1981-09; updated by RFC 1349, 2474, 6864; **9 verified errata per `rfc_info`, 10 per `rfc_errata`** (579, 583, 716, 5037, 6184, 6356, 7560, 7561, 8691, 9142; the technical ones are 716 and 6356) |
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
| EtherType values | `link.ethernet`, `link.vlan` | The IEEE EtherType registry, with the IANA Ethernet Numbers page as a convenience copy | **Unverified**; IPv4's value is read from RFC 894 and IP/ARP's from RFC 1042 p.48; the values for IPv6 and VLAN are not written anywhere in this repository until read |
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
default timestamp resolution, link-type numbers (including Ethernet's), EtherTypes (IPv6, VLAN; IPv4 and ARP are now read from RFC 894 and RFC 1042) and the tag layout of
802.1Q. All are required by rows and all are read from the sources above when `src.*` closes; none is taken from
memory, and a reviewer should treat any such number appearing in this repository before then as a defect.

## Read 2026-12-05 (three read-only subagent passes, results recorded here)

Each item below was read through `rfc_read`, `rfc_errata` or `rfc_info`; the subagents edited nothing. Section refs are
the ones the rows cite. RFC 894 and RFC 1042 have unnumbered sections and are cited by paragraph.

| Source | Read | Used by | Notes |
|---|---|---|---|
| RFC 791 3.1, 3.2 and errata | yes | `ip4.*` | Errata 716 (Stream ID length is 4) and 6356 (use the first fragment's IHL) are technical |
| RFC 6864 4, 4.1 | yes (4.2 onward not read) | `ip4.header` | Atomic datagram definition; ID ignored when atomic |
| RFC 1858 3, 4 and RFC 3128 2, 3 | yes | `ip4.fragment`, `hostile.fragment` | Tiny and overlapping fragment attacks; offset-1 rule is insufficient alone |
| RFC 8200 3, 4, 4.1, 4.2, 4.5, 8.1 | yes | `ip6.*`, `udp.header`, `csum.verify` | Erratum 5945 (technical, 4.5) **text not read**; 5256 editorial |
| RFC 9673 5.1, 5.2 | yes (4, 8 not read) | `ip6.ext` | Router-side relaxations; a passive decoder flags |
| RFC 5722 4 (erratum 3089), RFC 6946 4, RFC 7112 5 | yes (RFC 5722 3, RFC 7112 7 not read) | `ip6.fragment`, `hostile.fragment` | Overlap discards; atomic fragments stand alone; first fragment must hold the whole chain |
| RFC 9293 3.1, 3.2 and errata | yes | `tcp.*`, `csum.verify` | No erratum touches 3.1 or 3.2; the tool's banner claiming otherwise was contradicted by its lists |
| RFC 7323 2.2, 2.3, 3.2 | yes (4, 5 not read) | `tcp.options` | Window scale kind 3 length 3; timestamps kind 8 length 10 |
| RFC 768, RFC 9868 7 to 10, 14, 18 | yes (9868 11 not read) | `udp.header` | Surplus area and the length rules; erratum 8834 verified |
| RFC 1071 1, RFC 1624 3 | yes (1071 4.2 on not read) | `csum.verify` | The C code in RFC 1071 4.1 is wrong (errata 560, 4918) |
| RFC 894, RFC 1042 and errata | yes | `link.ethernet`, `link.unsupported` | RFC 894 errata 570 and 5141 fix "minimum" to "maximum"; RFC 1042 errata 1329 and 1330 are held |
| RFC 826, RFC 792, RFC 4443 2.1 | framing only | `link.unsupported` | Reported, not decoded |
| ISO/IEC TR 9577 Annex D (in the iso corpus) | yes | `link.unsupported` | Confirms SNAP identification; does not define the LLC SAP value, which is RFC 1042's |
| RFC 8618 1, 9, 15, RFC 8497 3.6 | yes | none (pointers) | Informative references only; no byte layouts. RFC 8618 lists `https://www.tcpdump.org/` for pcap and `https://github.com/pcapng/pcapng` (commit 3c35b6a, March 2019) for pcapng: **leads for `src.pcap` and `src.pcapng`, not sources**; the pcap man page `https://www.tcpdump.org/manpages/pcap.3pcap.html` is its normative reference. RFC 8497 mentions the media type `vnd.tcpdump.pcap` only |

## Link layer, as implemented (read 2026-12-13)

IEEE 802.3 and 802.1Q are still in no corpus. `src/link.rs` takes the Ethernet and tag layouts from IETF documents
that restate them, which is second-hand: where an IEEE text is obtained it replaces these. This supersedes, for
`link.ethernet` and `link.vlan`, the RFC 7133 line in the table above.

| Source | Read | Gives |
|---|---|---|
| RFC 9542 section 3, figures 2 and 3 | `rfc_read` | Destination, source, then an EtherType (0x0600 or more) or a frame length; LLC and SNAP after a length; 0x8870 as a length indication |
| RFC 7133 appendix A, figures A-1 to A-4 (no errata) | `rfc_read` | Widths of the two addresses and the type field; C-TAG (0x8100) and S-TAG (0x88a8) with 3 bits of priority, 1 of CFI or DEI, 12 of VLAN identifier; S-TAG outside C-TAG |
| RFC 6325 section 4.1.1; RFC 7780 section 7 | `rfc_read` | The same C-TAG layout; the middle bit is DEI since 802.1Q-2011 |
| IANA "Ethertypes" (`ieee-802-numbers`, file updated 2024-11-03) | `iana_lookup`, `iana_read` | 0x0000 to 0x05DC is a length; 0x0800, 0x0806, 0x86DD, 0x8100, 0x88A8 |
| RFC 1042 | `rfc_grep` | SNAP: DSAP and SSAP 170, control 3, organisation code, EtherType |
| `draft-ietf-opsawg-pcaplinktype-18` section 2.2.1 | local text | `LINKTYPE_ETHERNET` is 1 |

The VLAN depth cap of 4 is a decision of this crate; the sources show at most two tags.
