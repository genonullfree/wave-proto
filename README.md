# Wave Protocol

Wave is a simple protocol that runs over UDP and adds a layer of encryption
using ECDH to transfer an AES256GCM key for transparent security. This is a
simple and relatively safe way to quickly add a layer of encryption to any
hobby project.

## Configuration and Use

The beauty of Wave is that there is no configuration. The protocol handles
all encryption natively and transparently so you can get to the fun part of
network programming.

To add Wave to your rust project, simply do:
```bash
cargo add wave-proto
```

Then in your project files, import the following as necessary:
```rust
use wave-proto::Wave;
```

The Wave object is used to handle all the networking and encryption. This
object is instantiated in the following ways:
```rust
let w = Wave::new();            // This binds to a local ephemeral port
let w = Wave::listen();         // This binds to the Wave standard local port 9003
let w = Wave::listen_on(0u16);  // This binds to a user-defined port
```

Once instantiated, Wave can then "connect" to a remote network device
("connect" in quotes as this is over UDP). Encryption is established during
this connection phase.
```rust
// The connect function takes in an IP and port as a &str, and returns a
// SocketAddr for the connection to the remote host.
let remoteSA = w.connect("X.X.X.X:####").await?;
```

This SocketAddr is used for some of the communication management. The reason is
currently due to how the Wave instance can handle encryption and communication
with multiple remote hosts simultaneously.

The initial transparent connection traffic flow and key exchange is like this:
```
client generates ECDH private +
    public values
client sends public value to server ---> server receives public value and generates
                                            it's own private + public values
                                    <--- server calculates the shared secret and
                                            sends its public value to the client
client receives the public value         server derives the handshake keys from
and calculates the shared secret            the shared secret via HKDF-SHA256

client derives the handshake keys
from the shared secret via HKDF-SHA256

client generates an AES256 key      ---> server receives the AES256 key, decrypts it
and sends it encrypted with the             and derives the session keys from it
handshake keys to the server

client derives the session keys
from the AES256 key
```

## Protocol Details

### Framing

Every Wave message is framed before encryption:
```
4 byte magic: b'wave'
4 byte length (big endian)
payload data[..length]
```
Messages are capped at 32 KiB of payload. Once a session is established, the
frame is encrypted with AES-256-GCM and transmitted as:
```
12 byte nonce
AES-256-GCM ciphertext + tag
```

### Key derivation

The raw ECDH shared secret is never used directly as an encryption key. Both
the handshake keys and the session keys are derived with HKDF-SHA256, using
two distinct info labels to produce a **separate key for each direction**:

```
i2r = HKDF-SHA256(ikm, info = "wave-proto v1 i2r")   // initiator -> responder
r2i = HKDF-SHA256(ikm, info = "wave-proto v1 r2i")   // responder -> initiator
```

The initiator (whoever called `.connect()`) encrypts with `i2r` and decrypts
with `r2i`; the responder does the reverse. Because the two directions never
share a key, neither peer can have its own traffic reflected back at it, and
each direction gets its own independent nonce sequence.

### Nonces and replay protection

The 12-byte GCM nonce is not random. It is four zero bytes followed by a
big-endian 64-bit send counter:
```
00 00 00 00 | counter (u64, big endian)
```
Since each direction has its own key and its own counter, a nonce can never
repeat under a given key.

That counter doubles as the packet's sequence number. Each peer tracks the
highest sequence number it has accepted plus a 64-packet sliding window
bitmap (the same scheme IPsec uses), so ordinary UDP reordering is tolerated
while replayed packets are rejected. The sequence number is only checked
*after* the GCM authentication tag verifies, so forged packets cannot advance
the window and lock out the legitimate peer. A rejected replay is dropped
without disturbing the session.

### Rekeying

A session key is retired after 2^20 messages or 32 GiB, whichever comes
first — both well below the limits for a single AES-GCM key. When the limit
is reached, the initiator transparently performs a fresh handshake before
sending, and the responder follows automatically. Only the initiator can
drive a rekey; if a responder reaches the limit it returns an error asking
the application to have the peer reconnect.

## Sending and Receiving

Once the connection is established, sending and receiving messages is now
relatively simple.
```rust
let sent_bytes = w.send(&remoteSA, data.as_bytes()).await?;
...
let (_remoteSA, message) = w.receive().await?;
```

## Message Queues

Wave also has simple message queuing capabilities. Instead of using `.send()`,
you need to use `.queue_send()`:
```rust
let sent_bytes_vec = w.queue_send(&remoteSA, data.as_bytes()).await?;
```
When this is used, Wave will check to see if the queue is empty or if it needs
to send the queue data first, and then the new message. If the queue is empty
and the send fails, the message is added to an internal Wave queue which will
then be attempted to be sent during the next call to `.queue_send()`. Queues
can be reset by calling `.queue_clear()`. The queue is convenient for use when
the remote host may not always be up. The messages in the queue will be sent
oldest first (FIFO). This function returns a vector of sent message length
values.


## Security Properties

What Wave **does** provide, once a session is established:

- Confidentiality and integrity of message contents (AES-256-GCM).
- Forward secrecy against passive recording, via ephemeral ECDH keys.
- Replay rejection within a 64-packet sliding window.
- Independent keys per direction, so traffic cannot be reflected.
- Automatic rekeying before a key is over-used.

### Man-in-the-middle: NOT protected against

**Wave does not authenticate peers.** The ECDH exchange is anonymous: public
keys are sent in the clear with no signature, certificate, pre-shared key, or
fingerprint check binding a key to the peer you think you are talking to.

An attacker positioned on the network path (or simply able to spoof UDP
packets between the two endpoints) can complete one handshake with the client
and a separate one with the server, then relay traffic between them —
reading and modifying everything in transit. Neither side can detect this.

Forward secrecy does not help here: it protects recorded traffic from being
decrypted later, but an active attacker who man-in-the-middles the handshake
holds the keys from the start.

This means Wave protects you from **passive eavesdroppers**, not from an
active attacker. Do not use it where an adversary can be on the network path.
Fixing this requires authenticating the exchanged public keys — signing them
with a long-term identity key, pinning them on first use, or mixing a
pre-shared secret into the handshake — which Wave does not currently do.

### Other known limitations

- Peers are identified only by UDP source address, which is spoofable.
- An idle `receive()` waiting for a first packet blocks indefinitely by design.
  Only the handshake is bounded (see below); if your application expects a
  reply within some deadline, impose that deadline yourself.
- Undecryptable packets are dropped without tearing down the session, but a
  well-formed plaintext public key from a spoofed source address will still
  reset it and force a renegotiation.

## Handshake timeouts

Every read taken *during* a handshake is bounded, defaulting to 10 seconds:

```rust
let mut wave = Wave::listen_at(9003).await?;
wave.set_handshake_timeout(Duration::from_secs(3));
```

On expiry the call returns an error and the half-open session is discarded, so
a peer that opens a handshake and then goes silent — through malice, a crash,
or packet loss — cannot park a `receive()` call or leave state behind.

The deadline covers the whole wait rather than each individual read. That
distinction matters: with a per-read deadline, a third party trickling packets
from an unrelated address would reset the clock indefinitely while the peer you
are actually waiting on stays silent.

An idle `receive()` is deliberately *not* bounded by this — a server waiting
for its first packet from anybody should block.

## Compatibility

Version 0.1.0 changed key derivation and nonce construction. It is **not wire
compatible with 0.0.3** — both peers must be running the same major version.


**DISCLAIMER**
This protocol has not been audited nor designed for top-tier security and
safety. It was designed with basic encryption principles in mind but does not
cover all edge cases and is likely flawed. In particular it does **not**
authenticate peers and so does not defend against an active man-in-the-middle
attacker; see the Security Properties section above. See license file for more
details, but basically: use at your own risk.
