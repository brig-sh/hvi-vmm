# Networking

hvi gives a guest one virtio-net device, or none. There is no second NIC and
no hotplug.

Three modes back that device. They are selected by flag, and the first one
given wins: `--net-tap`, then `--net-gateway`, then `--net-stub`. Passing more
than one is not an error, so pass one.

## Mode comparison

| | `--net-stub` | `--net-gateway <sock>` | `--net-tap <dev>` |
| --- | --- | --- | --- |
| Platforms | all three | all three | Linux only |
| Real egress | no | yes | yes |
| Guest address | 10.0.2.15 | from the gateway (10.87.0.2) | whoever configures it |
| Gateway | 10.0.2.2 | 10.87.0.1 | the other end of the tap |
| DNS server | 10.0.2.3 | 10.87.0.1 | external |
| Who runs it | hvi | an external gvisor-tap process | whoever owns the netns |
| TLS SNI recorded | no | yes | yes |
| `--net-mac` honoured | yes | yes | yes |

## The built-in stub stack: `--net-stub`

`--net-stub` runs a small user-space network stack inside the VMM. It is a stub
in the sense that matters: it answers, and it forwards nothing. `--net` is kept
as a deprecated alias. It needs no privileges, no entitlement and no host
configuration, which makes it the right choice for a first boot and for tests.
It is not a way onto the network.

It answers four things, and each is narrower than "supports the protocol":

- **ARP**, but only requests (opcode 1) for `10.0.2.2` and `10.0.2.3`. Any
  other target gets no reply.
- **ICMP**, but only echo request (type 8).
- **DHCP**, but only DISCOVER and REQUEST. The reply carries a 24-hour lease,
  netmask `255.255.255.0`, router `10.0.2.2` and DNS `10.0.2.3`.
- **DNS**, over UDP to `10.0.2.3:53`, and with the limits below.

TCP is seen and recorded, and it is not forwarded. A guest that opens a TCP
connection gets nothing back.

The stack keeps up to a queue's worth of replies for a guest with no receive
buffer posted, and drops those past it.

### DNS

The stack parses the question and records the name. It refuses a question that
uses a compression pointer, and one whose name runs past the end of the message
without room for the type and class.

**The stack resolves no name.** The reply carries the question and no answer
record, so the guest's resolver gets no address and does not wait:

```text
$ nslookup example.com 10.0.2.3
Server:		10.0.2.3
Address:	10.0.2.3:53

Non-authoritative answer:
```

For name resolution use `--net-gateway` or `--net-tap`, which resolve through
something outside the VMM.

## An external gateway: `--net-gateway <socket>`

This relays raw frames over a Unix stream socket to a gvisor-tap-vsock
process, which owns the DHCP, DNS and NAT. The wire format is the QEMU stream
protocol: each frame carries a 4-byte big-endian length prefix.

hvi is the client here. The gateway must already be listening.

```sh
hvi boot --kernel <Image> --net-gateway /run/hvi/gateway.qemu
```

If the socket cannot be reached, hvi fails the boot with an error that names the
socket:

```text
hvi: --net-gateway /run/hvi/gateway.qemu: connecting to the gateway: No such file or directory (os error 2)
```

A socket path is also subject to the platform's `sockaddr_un` length limit,
and an over-long path fails the same way.

A gateway that stops reading holds up the guest's outgoing traffic and nothing
else. hvi holds the one frame the socket has no room for and takes no more from
the guest until the socket has room, so the guest's own stack holds the traffic
meanwhile. No frame is lost while the device runs. Frames from the gateway still
reach the guest, and the guest keeps running.

While the guest has no receive buffer posted, hvi does not read the gateway or
the tap, so their frames wait there. See
[architecture.md](architecture.md#the-nics-worker).

A gateway that closes the connection is reported once on stderr:

```text
[hvi] virtio-net: the gateway at /run/hvi/gateway.qemu closed; frames are dropped
```

From then on hvi takes the guest's frames, records them and drops them. It does
not connect again. hvi also adds a `vmm.net_lost` record to the ledger and takes
the device's link down, so a guest whose driver reads the link's status reports
no carrier on the interface. See [Link status](#link-status).

CAUTION: The gateway enforces whatever egress policy it enforces. hvi does not
filter egress in this mode. Do not describe traffic through an external
gateway as filtered by hvi.

## Link status

The device offers `VIRTIO_NET_F_STATUS` whichever way it reaches the host, and
its configuration space carries the link's status after the MAC. The link is up
from boot. When hvi loses the gateway or the tap, it takes the link down and
raises a configuration change notification. Linux then turns the interface's
carrier off and stops its transmit queues, so `ip link` shows `NO-CARRIER`. The
interface keeps its addresses and its routes, and a connection in progress
stalls: it gets no error. A driver that does not take the feature assumes the
link is up, and sees the loss only as frames that get no answer.

hvi finds the loss when it next reads or writes the backend. It reads the
backend only while the guest has a receive buffer posted, so a guest that posts
none and sends nothing keeps its link up until it does either.

The link stays down across a reset of the device, and hvi raises the
notification at each activation that finds it down.

## A Linux tap: `--net-tap <dev>`

hvi attaches to a tap device that already exists. It does not create one, does
not configure addresses, and does not bring it up. Whoever owns the network
namespace does that.

The device is opened through `/dev/net/tun` with `IFF_TAP`, `IFF_NO_PI` and
`IFF_VNET_HDR`, and the vnet header size is set to the `virtio_net_hdr_v1`
length rather than tun's legacy default. No offloads are negotiated. A tap that
outlives its user keeps the offloads that user set, so hvi turns them off each
time it opens one.

The guest's own virtio-net header never reaches the host. hvi drops the
header from each transmit chain and writes an all-zero header in its place,
so the kernel sees no checksum-offload or segmentation request that a guest
chose (`VIRTIO_NET_HDR_F_NEEDS_CSUM`, `csum_start`, `csum_offset`, GSO). A
host-kernel bug in deferred checksum completion, such as the October 2026
`ip_do_fragment()` disclosure (PwnEscape), is not reachable from a guest on
hvi. The host kernel still needs its own fix for any other VMM on the same
host that forwards the guest's header.

An interface name must be 1 to 15 bytes. A tap that cannot be opened fails the
boot and names the interface.

A tap write that returns `EAGAIN` is treated as a gateway that stops reading:
hvi holds the frame until the write goes through. A tap's own queue does not
fill, since the kernel takes each frame or drops it. A frame the tap refuses for
another reason, such as an interface that is down, is dropped, with one line on
stderr the first time.

A tap whose interface is deleted is lost, as a gateway that closes its
connection is: hvi reports it on stderr, adds a `vmm.net_lost` record, takes the
device's link down, and from then on takes the guest's frames, records them and
drops them. A frame the guest sends while the kernel is still removing the
interface can be refused first, with the line of a refused frame before the one
of the loss. See [Link status](#link-status).

hvi writes the guest's frames to the tap as the guest built them. It filters no
source MAC or IP address, and no ARP, DHCP server or router advertisement
traffic. Put each sandbox's tap on a segment of its own, or filter on the host
side of the tap.

On macOS the flag is refused after the backend starts:

```text
hvi: --net-tap tap0: no /dev/net/tun on macOS; use --net-gateway
```

### `--net-mac`

`--net-mac` sets the MAC the guest NIC presents. Every backend honours it, on
every networking mode, and a value that does not parse fails the boot at
argument-parsing time, like every other malformed flag.

Two modes need it for different reasons. Under `--net-tap`, a `tc mirred`
redirect hands hvi the veth's frames unchanged, so the guest has to answer to
the veth's address or every reply is dropped as not addressed to it. Under
`--net-gateway`, the gateway keys its DHCP leases by MAC: two guests
presenting the same one are a single host as far as it is concerned, the
second lease overwrites the first, and the guest that is not being addressed
goes quiet. That is why running more than one guest against one gateway
needs it.

Two things that are easy to miss:

- Omitting it under `--net-tap` is accepted. The guest keeps the default MAC,
  which under a redirect usually means it receives nothing.
- The built-in stack addresses its synthesized replies to whatever MAC the
  guest was given, so an override there is consistent rather than merely
  advertised.

## What the ledger records

With `--events <path>`, hvi writes a `net` record for observed traffic, unless
the ledger's buffer is full (see
[observability.md](observability.md#when-a-record-reaches-the-file)). Two
properties decide what those records can be used for:

- **They are per packet, not per flow.** There is no flow table and no
  aggregation. One DNS lookup that retransmits produces two identical records.
- **They are egress only.** The `direction` and `guest_initiated` fields are
  constants in the code, not observations. Inbound frames produce no record.
- **Every header field is the guest's.** The five-tuple is read from the frame
  the guest sent, so `src_ip` is whatever address the guest wrote there.
  `src_ip_leased` says whether it is the address DHCP leased to the guest. On
  the built-in stack that is `10.0.2.15`. Under a gateway or a tap it is the
  `yiaddr` of the first DHCP ACK for the guest's MAC that echoes the
  transaction id of the guest's open DISCOVER or REQUEST and that reached an
  RX buffer the guest had posted. A later ACK for the same transaction leases
  nothing. A NAK that answers the request the same way, a RELEASE the guest
  sends and a device reset clear the lease. The lease time (option 51) is not
  tracked. The device does not know the DHCP server's address, so a guest that
  cooperates with a host it can reach can still forge an ACK: treat the field
  as a hint, not as proof. It is absent while the device has seen no lease,
  which includes a guest configured with a static address, and on the DHCP
  traffic a guest sends from `0.0.0.0` before it has one. Attribute a record
  to a sandbox by `sandbox_id`, not by `src_ip`.

A record looks like this:

```json
{"sandbox_id":"hvi","ts":1788992154919811000,"provenance":"boundary","source":"net","payload":{"five_tuple":{"proto":17,"src_ip":"10.0.2.15","src_port":43098,"dst_ip":"10.0.2.3","dst_port":53},"src_ip_leased":true,"direction":"egress","guest_initiated":true,"bytes":37,"dns":"example.com"}}
```

`bytes` is the length of the layer-4 slice, not the IP total length.

## What TLS SNI observation establishes

Under `--net-tap` and `--net-gateway`, hvi parses the server name out of a TLS
ClientHello and puts it in the record. The built-in `--net-stub` stack does
not do this at all.

An SNI value tells you one thing: **this guest sent a packet that claimed to
be starting a TLS session with that name.** It is a useful signal. It is not
any of the following:

- Proof that the connection was established, or that anything was sent.
- The identity of the application that sent it.
- Authorization. Observing a name is not permitting or denying it.
- Complete. A ClientHello split across segments, a resumed session, encrypted
  ClientHello, QUIC, and any non-TLS protocol all yield no name.

Do not build an allowlist on this field. It is an observation of what a
hostile guest chose to put on the wire.

## See also

- [observability.md](observability.md) for the ledger and the I/O trace.
- [security.md](security.md) for the confinement.
- [cli.md](cli.md) for the flags.
