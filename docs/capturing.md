# Capturing on a Hyper-V host

How to record what a guest sends and receives while it network boots, and turn it into a pcapng file that `pcapkit`
reads. Nothing here runs from this crate. **None of these commands has been run by this project**: "verified" below
means the text was read in Microsoft's documentation, not that it was tried on a host (`ROADMAP.md`, rows
`hv.capture.howto` and `hv.capture.pktmon`).

## Marks

- **verified**: the command and every option in it are in the Microsoft Learn page named, read from the local msdocs
  collection of `primarysource`.
- **unverified**: not in any page read. Check it on the host before relying on it.

| Page | `ms.date` | Retrieved | sha256 (prefix) |
|---|---|---|---|
| `msdocs:pktmon-command` | 2021-06-24 | 2026-12-05 | `7033174bdf241733` |
| `msdocs:pktmon-filter-add` | 2021-06-24 | 2026-12-05 | `b1ad877468b8ad9c` |
| `msdocs:pktmon-start` | 2021-06-24 | 2026-12-05 | `e6766411e11bed25` |
| `msdocs:pktmon-etl2pcap` | 2021-06-24 | 2026-12-05 | `8e39e353992c249f` |
| `msdocs:pktmon` | 2025-05-05 | 2026-12-05 | `cb4032eddd91fa29` |

## Where to capture

With the guest on an Internal virtual switch, the host's `vEthernet (<switch name>)` adapter sees what the guest
exchanges with the host. **unverified**: taken from pxekit's `docs/research/hyperv-network-boot.md` section 4.4, not
read from a Microsoft page here.

## Steps

`pktmon` is in-box (**verified**, `msdocs:pktmon-command`). That it needs an elevated prompt is **unverified**.

1. Help for the version on the host (**verified**: `help` is a listed command).

       pktmon help

2. List the packet processing components (**verified**: `list` is a listed command; its own page was not read).

       pktmon list

3. Filter by the guest's MAC address. **verified**: `filter add` and `-m`, which matches source or destination.
   **unverified**: that the address is written with hyphens.

       pktmon filter add guest -m 00-15-5D-AA-00-02

   A packet is reported if it matches all conditions of at least one filter, and up to 32 filters can be active
   (**verified**). Ports are filtered with `-p`, which does not tell source from destination (**verified**). A port
   filter alone misses the rest of a TFTP transfer, which moves to other ports; filter by MAC.

4. Start, on network adapters only, keeping whole packets (**verified**, `msdocs:pktmon-start`).

       pktmon start --capture --comp nics --pkt-size 0 --file-name boot.etl

   `--pkt-size 0` matters: **the default logs only 128 bytes of each packet** (**verified**), which cuts a DHCP
   message short. The default log mode is circular with a 512 MB limit, so the oldest events are overwritten when it
   is full (**verified**).

5. Boot the guest, then stop (**verified**: `stop` is a listed command).

       pktmon stop

6. Convert to pcapng (**verified**, `msdocs:pktmon-etl2pcap`).

       pktmon etl2pcap boot.etl --out boot.pcapng

7. Remove the filters afterwards. **unverified**: the spelling below is from no page read here.

       pktmon filter remove

## What the converted file does not say

All **verified** in `msdocs:pktmon-etl2pcap`:

- Dropped packets are left out by default. `--drop-only` converts only the dropped ones, into a second file.
- The pcapng does not distinguish a flowing packet from a dropped one.
- It does not record which networking component captured a packet. `--component-id <id>` converts one component.

So one packet seen at several components may appear more than once. What the file actually holds (block types, options,
link type, timestamp resolution, duplicates) is **unverified** until a real capture is read (`hv.capture.pktmon`).

## The guest side

The guest firmware gives no log of its own that this project knows of; the host capture and the VM console are the
evidence. **unverified**: second-hand from pxekit's research document, section 4.4.

## Reading the capture

From this repository:

    cargo run -p pcapkit-cli -- info boot.pcapng
    cargo run -p pcapkit-cli -- list boot.pcapng --udp-port 67 --udp-port 68 --udp-port 69

In code, `pcapkit::flow::packets` with a `PortFilter` yields the datagrams in file order, and `Packet::direction` says
which way each went for a given MAC address.

Keep captures outside the repository, and record each one's sha256, date, host build and tool version
(`hv.capture.sample`).
