# Implementation notes

What Owly does where [the spec](SPEC.md) leaves a choice, and what it does to work with Apple devices from radios and an OS that AirDrop wasn't built for. None of it is part of the protocol: another implementation can choose differently and still conform.

Requirements here have IDs with the prefix `OWLY` and follow the spec's conventions (§0.1). Tests cite them the same way, and `cargo xtask coverage` reads them along with the spec's.

## Choices

- **Receiver port (MDNS-1):** Owly's receiver listens on TCP `8771`, the port omdrop's firewall rule opens on `awdl0`, and publishes it in SRV. The sender's probe under DISC-5 goes to `8770`, the port Apple devices listen on.
- **TXT flags (MDNS-5):** `0x089`. DVZip isn't advertised, so Apple senders upload gzip.
- **Decline (ASK-2):** a declined or timed-out `/Ask` gets `401`, then the connection is closed.
- **AWDL values:** Owly announces AWDL version 3.4; HT capability info `0x11ce`, A-MPDU parameters `0x1b` and RX MCS mask `0xff` (one stream); and Data Path State flags `0x8f24`, with country code `X0\0`, its master channel in the social channel map, its AWDL address and 2 bytes of extended flags.
- **A-MSDU (AWDL-14):** at most 16 subframes are unpacked from a frame, and a frame with more is dropped.
- **Identity (§7):** `owly-airdrop` doesn't implement Contacts Only. On Omarchy, omdrop-core does, with an identity extracted from the user's Mac by `seemoo-lab/airdrop-keychain-extractor`, since Linux has no way to get one of its own. `omdrop-plugin/docs/identity-contract.md` says how it's stored and presented.

## Radio placement

A Linux Wi-Fi card can't hop channels the way an Apple device does, so `owly-radio` runs AWDL in one of two placements:

- **Shared:** the radio stays on the access point's channel and advertises only the slots where a peer's sequence names that channel (AWDL-12). Multicast goes in AWDL's multicast slots, where the peer is on that channel.
- **Fixed:** the radio stays on one channel and advertises it in every slot. A peer visits it for a slot or two in sixteen, so multicast goes in any slot, with the 3 TU guard (AWDL-16).

Accepting Block Ack (AWDL-15) only helps where the hardware answers A-MPDUs itself: `rx_ampdu` in `crates/owly-radio/drivers.toml` says which cards do.

## Workarounds

**OWLY-1** (receiver, SHOULD) Owly's radio doesn't carry the receiver's records in the Service Response TLV, so the receiver announces in bursts (MDNS-7). The burst depends on the placement, so the radio layer chooses it, and it SHOULD be:

| Placement | Copies | Apart | Pause between bursts |
|---|---|---|---|
| Shared | 3 | 50 ms | 3 s |
| Fixed | 64 | 16.4 ms (16 TU, one AW, for a whole 16-slot period) | 3 s |

**OWLY-2** (SHOULD) A node SHOULD send each valid peer an ICMPv6 echo request, link-local to link-local, every 3 s, which makes Apple peers learn its neighbor entry. Its replies need not reach the IP stack.

- **Finding a receiving iPhone (DISC-5):** an iPhone's mDNS doesn't reach a Linux node's `awdl0`, so Owly's sender also tries `/Discover` at each AWDL peer while it advertises over BLE, and keeps trying until the phone wakes. `owly browse` does the same when owlyd has the radio up.
- **Early SYNs (AWDL-18):** `owly-awdl` hands packets to the kernel's IP stack, whose SYN-ACK would wait on neighbor discovery, which AWDL doesn't carry. So it holds the SYN until the peer's neighbor entry exists.
- **MAC address (AWDL-2):** if udev or NetworkManager rewrites `awdl0`'s MAC address, peers connect to an address the interface doesn't have. `owly-radio` pins it for the session.
- **Firewall (NET-4):** host firewalls must let TCP `8771` in from `fe80::/10` on `awdl0`. `owly-radio`'s probe warns when ufw is on, `omdrop firewall install` adds the rule, and the NixOS module opens the port.
- **Unflagged FCS:** some drivers, such as ath12k on the Qualcomm WCN7850, append the FCS to captured frames without setting radiotap's FCS flag, so every frame ends in four bytes that don't parse. When the flag is missing, `owly-radio` strips the last four bytes if they are the CRC-32 of the rest.

## Testing

- Fuzzing and robustness tools are never pointed at Apple devices we don't own. Current iOS and macOS `sharingd` hits a `fatalError` on an unknown HTTP path (HTTP-6), and has crashed on deeply nested XML plists and malformed HTTP framing. That takes down AirDrop, AirPlay, Handoff, Universal Clipboard and Continuity Camera on the target until `launchd` restarts it.
- [conformance.md](conformance.md) lists the conformance tests, and [open-questions.md](open-questions.md) what still needs a capture.


## MediaTek automatic presence

The explicit radio.toml setting `presence = "auto"` chooses Fixed on an
associated social channel (6, 44, or 149), Visit on other associated channels,
and Standalone when disconnected. The default remains Fixed. Selection
is made when the backend starts, not from the application's earlier Probe.
The chosen mode is pinned to that session. Automatic Fixed ends on association
loss or a channel change; Standalone uses the kernel lease's ownership checks.
A subsequent session selects again. Auto never disconnects a router, changes
regulatory settings or promises simultaneous channels. An unsupported connected
channel fails instead of forcing standalone.

The optional boolean `managed_monitor` in the acquired link dictionary reports
that the backend owns firmware monitor lifetime. It is true for Standalone and
omitted/false for Fixed; older dictionaries decode as false. A malformed value
invalidates the link. Clients use the acquired value for that session instead
of re-resolving configuration or association between acquire and monitor setup.
This allows the Media Share add-on to enable/disable its legacy connected monitor
only for Fixed, while owlyd owns the standalone monitor and lease together.

## MediaTek capture cleanup

The stock ICS character device's release operation only decrements its open
count. Owly explicitly sends ICS_ON_OFF=0 before closing its receiver, including
partial ioctl setup and asynchronous registration failures. The unsupported
private SNIFFER command is omitted; the supported ICS ioctls enable the feed.
The owned receiver is exclusive to this backend; do not run another ICS reader
concurrently. Process termination that skips destructors still needs explicit
recovery; this change does not establish that closing a descriptor resets firmware.

## MediaTek initial admission retry

Standalone startup shares one five-second busy-retry deadline across the configured
channel order. EBUSY admission replies are retried on the current channel at up to
100ms intervals; other errors fall through immediately as before. Initial admission
still requires an idle, disconnected station. No scan cancellation, forced tuning
or association changes are performed. Grant readiness keeps its existing separate
three-second bound. The deadline limits added waiting, not kernel I/O duration.
Persistent busy still fails cleanly; a foreign active standalone session is refused
before enabling capture. Connected Fixed startup does not use this retry.
