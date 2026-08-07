use aes_gcm::{
    Aes256Gcm, Key,
    aead::{Aead, KeyInit, OsRng},
};
use anyhow::{Result, anyhow};
use async_net::UdpSocket;
use hkdf::Hkdf;
use k256::{
    EncodedPoint, PublicKey,
    ecdh::{EphemeralSecret, SharedSecret},
};
use sha2::Sha256;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::time::Duration;
use zeroize::Zeroize;

#[derive(Clone)]
pub struct Wave {
    socket: UdpSocket,
    // Keyed by peer address: every lookup on the packet path is a hash lookup
    // rather than a linear scan of every peer we have ever spoken to.
    remote: HashMap<SocketAddr, Remote>,
    // Messages that failed to send, keyed by their destination.
    queues: HashMap<SocketAddr, Vec<Vec<u8>>>,
    // Packets read from the socket while waiting on a specific remote
    // (e.g. mid-handshake) that turned out to be from a different remote.
    // Buffered here so a later, unrelated receive() can still see them.
    // Stays a Vec: arrival order is meaningful here, unlike peer state.
    pending: Vec<(SocketAddr, Vec<u8>)>,
    // How long a mid-handshake read will wait before giving up. See
    // HANDSHAKE_TIMEOUT.
    handshake_timeout: Duration,
}

#[derive(Clone)]
struct Remote {
    addr: SocketAddr,
    crypto: Option<Crypto>,
    status: Status,
    role: Role,
}

// Which side of the handshake we are for a given remote. This selects which
// of the two directional keys we encrypt with and which we decrypt with, so
// the two directions never share a key (and therefore never share a nonce
// sequence). The initiator is whoever called connect().
#[derive(Clone, Copy, Debug, PartialEq)]
enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Debug, PartialEq)]
enum Status {
    Start,
    Ecdh,
    Encrypted,
}

impl Wave {
    const WAVE: &[u8] = &[0x77, 0x61, 0x76, 0x65];
    const MAX_DATA: usize = 32768; // 32 * 1024
    const MAX_MSG: usize = Self::MAX_DATA + 8;
    // Bounds how many out-of-order packets we'll buffer while waiting on a
    // specific remote, so a flood of unrelated packets can't grow `pending`
    // unboundedly while a handshake is in progress.
    const MAX_PENDING: usize = 64;
    // How long a *mid-handshake* read waits for the peer to say the next thing
    // before the handshake is abandoned. Only the handshake is bounded: an
    // idle receive() waiting for a first packet from anybody still blocks
    // indefinitely, which is what a server wants.
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

    pub async fn new() -> Result<Self> {
        Self::listen_at(0).await
    }

    pub async fn listen() -> Result<Self> {
        Self::listen_at(9003).await
    }

    pub async fn listen_at(port: u16) -> Result<Self> {
        let socket = UdpSocket::bind(format!("0.0.0.0:{port}")).await?;

        Ok(Self {
            socket,
            remote: HashMap::new(),
            queues: HashMap::new(),
            pending: Vec::new(),
            handshake_timeout: Self::HANDSHAKE_TIMEOUT,
        })
    }

    // Override how long mid-handshake reads wait before failing. Lower it on
    // a low-latency link to free up a stalled handshake sooner; raise it on a
    // lossy or high-latency one.
    pub fn set_handshake_timeout(&mut self, timeout: Duration) {
        self.handshake_timeout = timeout;
    }

    pub fn debug_print_remotes(&self) {
        for r in self.remote.values() {
            println!("Connected Addr: {:?} Status: {:?}", r.addr, r.status);
        }
    }

    pub fn debug_queue_info(&self) {
        for (addr, messages) in &self.queues {
            println!("Queue Addr: {:?} Messages: {}", addr, messages.len());
        }
    }

    pub async fn connect(&mut self, remote: &str) -> Result<SocketAddr> {
        let addr: SocketAddr = remote.parse()?;

        // A handshake that fails part way through leaves a half-open peer
        // entry — no crypto, but Status::Ecdh — which would poison a later
        // genuine handshake with the same peer. Drop it on any error so the
        // next connect() starts clean.
        match self.connect_inner(addr).await {
            Ok(addr) => Ok(addr),
            Err(e) => {
                self.reset_remote(&addr);
                Err(e)
            }
        }
    }

    async fn connect_inner(&mut self, addr: SocketAddr) -> Result<SocketAddr> {
        self.socket.connect(addr).await?;

        // Reset any crypto. We are the initiating side of this handshake.
        let mut remote = self.lookup_remote(&addr)?;
        remote.crypto = None;
        remote.status = Status::Ecdh;
        remote.role = Role::Initiator;
        self.update_remote(&remote);

        // Generate private and public keys
        let secret = Crypto::gen_secret();
        let public = Crypto::gen_pk_bytes(&secret);

        // Send our public key, then wait for the peer's — specifically from
        // the peer we are connecting to, and not forever. Going through
        // recv_raw_from() rather than receive() also means a packet from some
        // unrelated peer is buffered for later instead of being answered with
        // a whole responder-side handshake from inside connect().
        self.send_inner(&remote.addr, public.as_bytes()).await?;
        let raw = self.recv_raw_from(&addr).await?;
        let remote_public = Self::unpackage(&mut raw.as_slice())?;

        // Derive the handshake keys from the ECDH shared secret via HKDF
        // rather than using the raw secret as an AES key directly.
        let ss = Crypto::gen_shared_secret(&remote_public, &secret)?;
        remote.crypto = Some(Crypto::derive(ss.raw_secret_bytes(), Role::Initiator)?);
        self.update_remote(&remote);

        // Generate the AES256 session key and send it to the remote,
        // encrypted under the handshake keys
        let key = Aes256Gcm::generate_key(OsRng);
        self.send_inner(&remote.addr, key.as_slice()).await?;

        // Derive the session keys from the transported key
        remote.crypto = Some(Crypto::derive(&key, Role::Initiator)?);
        remote.status = Status::Encrypted;
        self.update_remote(&remote);

        Ok(addr)
    }

    fn update_remote(&mut self, remote: &Remote) {
        self.remote.insert(remote.addr, remote.clone());
    }

    // Forget a peer entirely. Used to clear a half-open session after a failed
    // or timed-out handshake, so a stalled peer leaves nothing behind.
    fn reset_remote(&mut self, addr: &SocketAddr) {
        self.remote.remove(addr);
    }

    // A blank session for a peer we have not spoken to yet.
    fn new_remote(addr: SocketAddr) -> Remote {
        Remote {
            addr,
            crypto: None,
            status: Status::Start,
            // An unknown peer contacting us means we are the responder;
            // connect() overrides this when we initiate.
            role: Role::Responder,
        }
    }

    fn lookup_remote(&self, addr: &SocketAddr) -> Result<Remote> {
        // Return a *copy* of the Remote struct if it exists for the endpoint,
        // else a fresh one. This deliberately does not remove the stored
        // entry: callers mutate the copy and persist it with update_remote(),
        // so an early return on any error path leaves the existing session
        // intact instead of silently dropping the peer.
        //
        // Used by paths that must hold peer state across an await (the
        // handshake). The steady-state send/receive paths mutate the stored
        // Remote in place instead, and so never copy a key schedule.
        match self.remote.get(addr) {
            Some(remote) => Ok(remote.clone()),
            None => Ok(Self::new_remote(*addr)),
        }
    }

    fn lookup_queue(&mut self, addr: &SocketAddr) -> Option<Vec<Vec<u8>>> {
        // Take the queued messages for this endpoint, if any.
        self.queues.remove(addr)
    }

    pub fn queue_clear(&mut self, addr: &SocketAddr) {
        // Find and return queue if it exists, and do nothing with it which drops it
        let _ = self.lookup_queue(addr);
    }

    pub async fn queue_send(&mut self, addr: &SocketAddr, data: &[u8]) -> Result<Vec<usize>> {
        let mut res = Vec::new();
        let mut err_queue = Vec::new();

        // Check for previous queue
        if let Some(mut messages) = self.lookup_queue(addr) {
            let mut success = true;
            // need to re-crypto if previous sends failed
            match self.connect(&addr.to_string()).await {
                Ok(_) => {}
                Err(_) => {
                    messages.push(data.to_vec());
                    self.queues.insert(*addr, messages);
                    return Ok(Vec::new());
                }
            }

            // Iterate through the queue
            for message in messages {
                // While succeeding...
                if success {
                    // Keep sending or else add all remaining messages to the queue
                    match self.send(addr, &message).await {
                        Ok(u) => res.push(u),
                        Err(_e) => {
                            success = false;
                            err_queue.push(message);
                        }
                    }
                } else {
                    err_queue.push(message);
                }
            }
            // If we failed to send all messages, re-add queue to self.queues
            if !err_queue.is_empty() {
                err_queue.push(data.to_vec());
                self.queues.insert(*addr, err_queue);
                return Ok(res);
            }
        }

        // Final send for current message, or append to queue
        match self.send(addr, data).await {
            Ok(u) => res.push(u),
            Err(_e) => err_queue.push(data.to_vec()),
        };

        // Final push queue
        if !err_queue.is_empty() {
            self.queues.insert(*addr, err_queue);
        }

        Ok(res)
    }

    pub async fn send(&mut self, addr: &SocketAddr, data: &[u8]) -> Result<usize> {
        // Re-handshake before the current session key reaches its usage
        // limits, so a long-lived connection never over-uses one key.
        let remote = self.lookup_remote(addr)?;
        if let Some(crypto) = &remote.crypto
            && crypto.needs_rekey()
        {
            match remote.role {
                // Only the initiator can drive a new handshake.
                Role::Initiator => {
                    self.connect(&addr.to_string()).await?;
                }
                Role::Responder => {
                    return Err(anyhow!(
                        "Session key for {addr} has reached its usage limit; \
                         the initiating peer must reconnect"
                    ));
                }
            }
        }

        self.send_inner(addr, data).await
    }

    // The actual send path. Split out from send() so that connect() can send
    // its handshake packets without re-entering the rekey check (which calls
    // connect(), which would otherwise recurse).
    async fn send_inner(&mut self, addr: &SocketAddr, data: &[u8]) -> Result<usize> {
        // Package message
        let mut buf = Vec::new();
        let data_len = data.len();
        if data_len > Self::MAX_DATA {
            return Err(anyhow!(
                "Message is too long ( {data_len} > {} )",
                Self::MAX_DATA
            ));
        }

        // Package up message
        Self::package(&mut buf, data)?;

        // Encrypt if crypto is in use. This mutates the stored session in
        // place, so the counter bump is persisted *before* transmitting by
        // construction — a failed send only burns a sequence number (the
        // peer's replay window tolerates gaps), whereas persisting afterwards
        // could reuse a nonce on the next send. There is no await between the
        // lookup and the mutation, so no copy of the key schedule is needed.
        let message = match self.remote.get_mut(addr).and_then(|r| r.crypto.as_mut()) {
            Some(crypto) => {
                // The nonce carries the send counter, which doubles as this
                // packet's sequence number for the peer's replay window.
                let nonce = Crypto::nonce(crypto.tx_counter);
                let mut ciphertext = crypto
                    .tx
                    .encrypt((&nonce).into(), &*buf)
                    .map_err(|e| anyhow!("Failed to encrypt message: {e}"))?;
                crypto.tx_counter += 1;
                crypto.tx_bytes += data_len as u64;
                let mut message = nonce.to_vec();
                message.append(&mut ciphertext);
                message
            }
            None => buf,
        };

        self.socket.send_to(&message, addr).await?;
        Ok(data_len)
    }

    pub async fn receive(&mut self) -> Result<(SocketAddr, Vec<u8>)> {
        let (source, raw) = self.recv_raw().await?;
        self.process_packet(source, raw).await
    }

    // Read the next raw datagram, preferring anything already buffered in
    // `pending` (left over from a prior handshake wait) over the socket.
    async fn recv_raw(&mut self) -> Result<(SocketAddr, Vec<u8>)> {
        if !self.pending.is_empty() {
            return Ok(self.pending.remove(0));
        }
        let mut buf = vec![0u8; Self::MAX_MSG];
        let (length, source) = self.socket.recv_from(&mut buf).await?;
        buf.truncate(length);
        Ok((source, buf))
    }

    // Read raw datagrams until one arrives from `expected`, or the handshake
    // timeout expires.
    //
    // The deadline covers the whole wait, not each individual read. A
    // per-read timeout would be reset by every packet that arrives, so an
    // attacker could hold this call open indefinitely by trickling noise from
    // some third address while the peer we actually want stays silent.
    async fn recv_raw_from(&mut self, expected: &SocketAddr) -> Result<Vec<u8>> {
        let timeout = self.handshake_timeout;
        match async_std::future::timeout(timeout, self.recv_raw_from_inner(expected)).await {
            Ok(result) => result,
            Err(_) => Err(anyhow!(
                "Timed out after {timeout:?} waiting for a packet from {expected}"
            )),
        }
    }

    // Datagrams from an address other than `expected` are buffered in
    // `pending` (bounded by MAX_PENDING) instead of being mistaken for the
    // packet we're waiting on, so a concurrent, unrelated remote can't desync
    // or hijack this handshake.
    async fn recv_raw_from_inner(&mut self, expected: &SocketAddr) -> Result<Vec<u8>> {
        if let Some(index) = self.pending.iter().position(|(addr, _)| addr == expected) {
            let (_, data) = self.pending.remove(index);
            return Ok(data);
        }

        loop {
            let mut buf = vec![0u8; Self::MAX_MSG];
            let (length, source) = self.socket.recv_from(&mut buf).await?;
            buf.truncate(length);
            if source == *expected {
                return Ok(buf);
            }
            if self.pending.len() >= Self::MAX_PENDING {
                self.pending.remove(0);
            }
            self.pending.push((source, buf));
        }
    }

    // Decrypt `data` for `remote` if crypto is established. `data` shorter
    // than the 12-byte nonce cannot possibly be valid ciphertext, so it is
    // treated the same as a decryption failure rather than indexed into.
    //
    // Returns Err for packets that should be dropped without disturbing the
    // session (replays, and undecryptable garbage).
    fn decrypt(remote: &mut Remote, data: &[u8]) -> Result<Vec<u8>> {
        let Some(crypto) = remote.crypto.as_mut() else {
            // No crypto yet: plaintext handshake traffic.
            return Ok(data.to_vec());
        };

        if data.len() >= 12
            && let Ok(plaintext) = crypto.rx.decrypt((&data[..12]).into(), &data[12..])
        {
            // Only check the sequence number *after* the AEAD tag verifies,
            // so forged packets cannot advance the replay window and lock
            // out the legitimate peer.
            let seq = u64::from_be_bytes(data[4..12].try_into()?);
            if !crypto.check_replay(seq) {
                // Drop, but leave the session intact: tearing it down here
                // would turn a single captured packet into a cheap forced
                // renegotiation.
                return Err(anyhow!("Replayed or stale packet (seq {seq}) dropped"));
            }
            return Ok(plaintext);
        }

        // Undecryptable. Only tear down the session if this actually looks
        // like the peer restarting the handshake with a fresh public key;
        // otherwise drop it so spoofed garbage cannot force a renegotiation.
        if Self::is_handshake_frame(data) {
            println!("Peer restarted the handshake. Reconfiguring crypto.");
            remote.crypto = None;
            remote.status = Status::Start;
            return Ok(data.to_vec());
        }

        Err(anyhow!("Undecryptable packet from {} dropped", remote.addr))
    }

    // Does this raw datagram look like a plaintext Wave-framed ECDH public
    // key, i.e. the first packet of a (re)handshake?
    fn is_handshake_frame(data: &[u8]) -> bool {
        match Self::unpackage(&mut &data[..]) {
            Ok(inner) => PublicKey::from_sec1_bytes(&inner).is_ok(),
            Err(_) => false,
        }
    }

    async fn process_packet(
        &mut self,
        source: SocketAddr,
        raw: Vec<u8>,
    ) -> Result<(SocketAddr, Vec<u8>)> {
        // Decrypt against the stored session in place. Nothing awaits between
        // the lookup and the mutation, so the established-session path — the
        // hot one — neither scans nor copies a key schedule. Mutating in
        // place also means any crypto reset or replay-window advance is
        // persisted before a parse error can bail us out, so the peer's state
        // is never computed and then discarded.
        let remote = self
            .remote
            .entry(source)
            .or_insert_with(|| Self::new_remote(source));
        let decrypted = Self::decrypt(remote, &raw);
        // If crypto is not yet in use, setup with ECDH. We are the responder.
        let needs_handshake = remote.crypto.is_none() && remote.status != Status::Ecdh;
        let plaintext = decrypted?;

        // Unpackage message
        let message = Self::unpackage(&mut plaintext.as_slice())?;

        if !needs_handshake {
            return Ok((source, message));
        }

        // A handshake that fails or times out part way through leaves the
        // peer half-open; drop it so a stalled or spoofed opener cannot park
        // state on us or poison the peer's next genuine handshake.
        match self.handshake_as_responder(source, &message).await {
            Ok(message) => Ok((source, message)),
            Err(e) => {
                self.reset_remote(&source);
                Err(e)
            }
        }
    }

    // Complete the responder side of a handshake whose opening public key
    // (`peer_public`) has just arrived, and return the peer's first real
    // application message.
    //
    // This holds an owned copy of the peer state, since it mutates it across
    // awaits; the copies are per-handshake, not per-packet.
    async fn handshake_as_responder(
        &mut self,
        source: SocketAddr,
        peer_public: &[u8],
    ) -> Result<Vec<u8>> {
        let mut remote = self.lookup_remote(&source)?;
        remote.role = Role::Responder;
        let private = Crypto::gen_secret();
        let public = Crypto::gen_pk_bytes(&private);
        let ss = Crypto::gen_shared_secret(peer_public, &private)?;
        self.send_inner(&remote.addr, public.as_bytes()).await?;
        remote.crypto = Some(Crypto::derive(ss.raw_secret_bytes(), Role::Responder)?);
        self.update_remote(&remote);

        // Receive the generated AES256 key, specifically from this remote
        // (not just whatever packet arrives next), and not indefinitely.
        let key_raw = self.recv_raw_from(&remote.addr).await?;
        let key_plain = Self::decrypt(&mut remote, &key_raw);
        self.update_remote(&remote);
        let k = Self::unpackage(&mut key_plain?.as_slice())?;
        if k.len() != 32 {
            return Err(anyhow!("Invalid session key length ( {} != 32 )", k.len()));
        }
        remote.crypto = Some(Crypto::derive(&k, Role::Responder)?);
        remote.status = Status::Encrypted;
        self.update_remote(&remote);

        // Likewise, wait for this remote's first real message
        let msg_raw = self.recv_raw_from(&remote.addr).await?;
        let msg_plain = Self::decrypt(&mut remote, &msg_raw);
        self.update_remote(&remote);
        Self::unpackage(&mut msg_plain?.as_slice())
    }

    fn package(sink: &mut impl Write, data: &[u8]) -> Result<()> {
        // Package the Wave protocol
        // ---
        // 4 byte magic: b'wave'
        // 4 byte length
        // payload data[..length]
        let mut out: Vec<u8> = Self::WAVE.to_vec();
        let length: u32 = data.len().try_into()?;
        out.append(&mut length.to_be_bytes().to_vec());
        out.append(&mut data.to_vec());

        sink.write_all(&out)?;
        Ok(())
    }

    fn unpackage(source: &mut impl Read) -> Result<Vec<u8>> {
        // Unpackage the Wave protocol
        // ---
        // 4 byte magic: b'wave'
        // 4 byte length
        // payload data[..length]
        let mut check = [0u8; 4];
        source.read_exact(&mut check)?;
        if check != Self::WAVE {
            return Err(anyhow!("Protocol header mismatch!"));
        }

        source.read_exact(&mut check)?;
        let length: u32 = u32::from_be_bytes(check);
        if length as usize > Self::MAX_DATA {
            return Err(anyhow!(
                "Wave payload is too long ( {length} > {} )",
                Self::MAX_DATA
            ));
        }

        let mut buf: Vec<u8> = vec![0; length.try_into()?];
        source.read_exact(&mut buf[..])?;
        Ok(buf)
    }
}

#[derive(Clone)]
struct Crypto {
    tx: Aes256Gcm,
    rx: Aes256Gcm,
    // Send counter, carried in the nonce of every outgoing packet. Starts at
    // 1 so that a fresh receiver state (rx_high 0) means "nothing seen yet".
    tx_counter: u64,
    tx_bytes: u64,
    // Highest sequence number accepted so far, plus a bitmap of the 64
    // sequence numbers below it, for replay detection under reordering.
    rx_high: u64,
    rx_window: u64,
}

impl Crypto {
    // Replay window width, in packets. Wide enough to absorb ordinary UDP
    // reordering, narrow enough to fit a single u64 bitmap.
    const WINDOW: u64 = 64;
    // Re-handshake once a key has covered this many messages or bytes. Both
    // sit far below the AES-GCM limits for a single key.
    const REKEY_MSGS: u64 = 1 << 20;
    const REKEY_BYTES: u64 = 1 << 35;

    // Derive the two directional keys from input keying material via
    // HKDF-SHA256. Both peers run this over the same IKM and get the same
    // pair; each assigns them to tx/rx according to its own role, so the two
    // directions never share a key. That is what makes a plain counter safe
    // to use as the GCM nonce.
    pub fn derive(ikm: &[u8], role: Role) -> Result<Self> {
        let hk = Hkdf::<Sha256>::new(None, ikm);
        let mut i2r = [0u8; 32];
        let mut r2i = [0u8; 32];
        hk.expand(b"wave-proto v1 i2r", &mut i2r)
            .map_err(|e| anyhow!("HKDF expand failed: {e}"))?;
        hk.expand(b"wave-proto v1 r2i", &mut r2i)
            .map_err(|e| anyhow!("HKDF expand failed: {e}"))?;

        let (tx_key, rx_key) = match role {
            Role::Initiator => (&i2r, &r2i),
            Role::Responder => (&r2i, &i2r),
        };
        let crypto = Self {
            tx: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&tx_key[..])),
            rx: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&rx_key[..])),
            tx_counter: 1,
            tx_bytes: 0,
            rx_high: 0,
            rx_window: 0,
        };

        i2r.zeroize();
        r2i.zeroize();
        Ok(crypto)
    }

    // The 12-byte GCM nonce is 4 zero bytes followed by the big-endian send
    // counter. Deterministic per key and direction, so it can never repeat.
    pub fn nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    // Sliding-window replay check, as used by IPsec. Returns false if `seq`
    // has already been seen or has fallen out of the window.
    pub fn check_replay(&mut self, seq: u64) -> bool {
        if seq > self.rx_high {
            // Ahead of everything seen so far: slide the window up.
            let shift = seq - self.rx_high;
            self.rx_window = if shift >= Self::WINDOW {
                0
            } else {
                self.rx_window << shift
            };
            self.rx_window |= 1;
            self.rx_high = seq;
            true
        } else {
            let diff = self.rx_high - seq;
            if diff >= Self::WINDOW {
                return false; // too old to judge; treat as a replay
            }
            let bit = 1u64 << diff;
            if self.rx_window & bit != 0 {
                return false; // already seen
            }
            self.rx_window |= bit;
            true
        }
    }

    pub fn needs_rekey(&self) -> bool {
        self.tx_counter >= Self::REKEY_MSGS || self.tx_bytes >= Self::REKEY_BYTES
    }

    pub fn gen_secret() -> EphemeralSecret {
        EphemeralSecret::random(&mut OsRng)
    }

    pub fn gen_pk_bytes(secret: &EphemeralSecret) -> EncodedPoint {
        EncodedPoint::from(secret.public_key())
    }

    pub fn gen_shared_secret(input: &[u8], secret: &EphemeralSecret) -> Result<SharedSecret> {
        let remote_public = PublicKey::from_sec1_bytes(input)?;
        Ok(secret.diffie_hellman(&remote_public))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    // Short enough to keep the timeout tests quick, long enough not to fire
    // spuriously on a loaded machine.
    const TEST_TIMEOUT: Duration = Duration::from_millis(300);
    // Ceiling for "did not hang". Well above TEST_TIMEOUT, well below the
    // 10s production default, so a regression to unbounded blocking fails
    // the assertion instead of stalling the run.
    const TEST_CEILING: Duration = Duration::from_millis(2000);

    // Bound a wait that the test expects to be satisfied. An idle receive()
    // blocks indefinitely by design — that is what a server wants — so a test
    // awaiting a specific reply has to impose its own deadline. Without this,
    // a broken crypto change shows up as a hung CI run rather than a failed
    // assertion, which is half of what made finding 8 painful.
    async fn expect_soon<T>(label: &str, fut: impl std::future::Future<Output = T>) -> T {
        match async_std::future::timeout(TEST_CEILING, fut).await {
            Ok(value) => value,
            Err(_) => panic!("{label} did not complete within {TEST_CEILING:?}"),
        }
    }

    // A plaintext Wave-framed ECDH public key: the opening packet of a
    // handshake.
    fn handshake_opener() -> Vec<u8> {
        let secret = Crypto::gen_secret();
        let public = Crypto::gen_pk_bytes(&secret);
        let mut frame = Vec::new();
        Wave::package(&mut frame, public.as_bytes()).unwrap();
        frame
    }

    #[test]
    fn package_success() {
        let mut sink: Vec<u8> = Vec::new();
        let data: Vec<u8> = vec![0x11, 0x22, 0x33, 0x44, 0x55];
        Wave::package(&mut sink, &data).expect("Failed to package");

        let expected: Vec<u8> = vec![
            0x77, 0x61, 0x76, 0x65, 0x00, 0x00, 0x00, 0x05, 0x11, 0x22, 0x33, 0x44, 0x55,
        ];
        assert_eq!(sink, expected);
    }

    #[test]
    fn unpackage_success() {
        let data: Vec<u8> = vec![
            0x77, 0x61, 0x76, 0x65, 0x00, 0x00, 0x00, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let unpackaged = Wave::unpackage(&mut data.as_slice()).expect("Failed to unpackage");

        let expected: Vec<u8> = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        assert_eq!(unpackaged, expected);
    }

    // Build a pair of Remotes sharing keying material, as the two ends of a
    // established session would after the handshake.
    fn remote_pair() -> (Remote, Remote) {
        let ikm = [0x5au8; 32];
        let mk = |role| Remote {
            addr: "127.0.0.1:1".parse().unwrap(),
            crypto: Some(Crypto::derive(&ikm, role).expect("derive")),
            status: Status::Encrypted,
            role,
        };
        (mk(Role::Initiator), mk(Role::Responder))
    }

    #[test]
    fn decrypt_short_packet_does_not_panic() {
        let (mut remote, _) = remote_pair();

        // Shorter than the 12-byte nonce: must not index-panic. It is not a
        // handshake frame either, so it is dropped with the session intact.
        let short = [0u8; 5];
        assert!(Wave::decrypt(&mut remote, &short).is_err());
        assert!(remote.crypto.is_some());
        assert_eq!(remote.status, Status::Encrypted);
    }

    #[test]
    fn garbage_packet_does_not_reset_session() {
        let (mut remote, _) = remote_pair();

        // Spoofed garbage must not be able to force a renegotiation.
        let garbage = [0xABu8; 64];
        assert!(Wave::decrypt(&mut remote, &garbage).is_err());
        assert!(remote.crypto.is_some());
        assert_eq!(remote.status, Status::Encrypted);
    }

    #[test]
    fn handshake_frame_does_reset_session() {
        let (mut remote, _) = remote_pair();

        // A plaintext framed public key is a peer restarting the handshake,
        // which must still reset the session so rekeying can be followed.
        let frame = handshake_opener();

        assert!(Wave::decrypt(&mut remote, &frame).is_ok());
        assert!(remote.crypto.is_none());
        assert_eq!(remote.status, Status::Start);
    }

    #[test]
    fn nonce_encodes_counter() {
        let nonce = Crypto::nonce(0x0102030405060708);
        assert_eq!(nonce[..4], [0, 0, 0, 0]);
        assert_eq!(
            u64::from_be_bytes(nonce[4..].try_into().unwrap()),
            0x0102030405060708
        );
    }

    #[test]
    fn derive_directions_are_opposite_and_distinct() {
        let ikm = [0x11u8; 32];
        let init = Crypto::derive(&ikm, Role::Initiator).unwrap();
        let resp = Crypto::derive(&ikm, Role::Responder).unwrap();

        // What the initiator encrypts, the responder can decrypt...
        let nonce = Crypto::nonce(1);
        let ct = init.tx.encrypt((&nonce).into(), b"ping".as_slice()).unwrap();
        assert_eq!(resp.rx.decrypt((&nonce).into(), &*ct).unwrap(), b"ping");

        // ...and the reverse direction uses a different key, so the
        // initiator's own rx key must not open its own tx ciphertext.
        assert!(init.rx.decrypt((&nonce).into(), &*ct).is_err());
    }

    #[test]
    fn replay_window_rejects_duplicates_and_accepts_reorder() {
        let ikm = [0x22u8; 32];
        let mut c = Crypto::derive(&ikm, Role::Responder).unwrap();

        assert!(c.check_replay(1));
        assert!(!c.check_replay(1), "exact duplicate must be rejected");

        // Out-of-order delivery within the window is fine...
        assert!(c.check_replay(5));
        assert!(c.check_replay(3));
        assert!(c.check_replay(4));
        // ...but each only once.
        assert!(!c.check_replay(3));
        assert!(!c.check_replay(5));

        // Anything that has fallen out of the window is refused.
        assert!(c.check_replay(1000));
        assert!(!c.check_replay(1000 - Crypto::WINDOW));
        assert!(c.check_replay(1000 - Crypto::WINDOW + 1));
    }

    #[test]
    fn replay_rejection_leaves_session_intact() {
        let (mut sender, mut receiver) = remote_pair();

        // Produce a genuine packet from the initiator...
        let crypto = sender.crypto.as_mut().unwrap();
        let nonce = Crypto::nonce(crypto.tx_counter);
        let ct = crypto.tx.encrypt((&nonce).into(), b"hello".as_slice()).unwrap();
        let mut packet = nonce.to_vec();
        packet.extend_from_slice(&ct);

        // ...which is accepted once, replayed unsuccessfully, and crucially
        // does not tear down the receiver's session when replayed.
        assert_eq!(Wave::decrypt(&mut receiver, &packet).unwrap(), b"hello");
        assert!(Wave::decrypt(&mut receiver, &packet).is_err());
        assert!(receiver.crypto.is_some());
        assert_eq!(receiver.status, Status::Encrypted);
    }

    #[test]
    fn rekey_triggers_at_message_limit() {
        let ikm = [0x33u8; 32];
        let mut c = Crypto::derive(&ikm, Role::Initiator).unwrap();
        assert!(!c.needs_rekey());
        c.tx_counter = Crypto::REKEY_MSGS;
        assert!(c.needs_rekey());

        let mut c = Crypto::derive(&ikm, Role::Initiator).unwrap();
        c.tx_bytes = Crypto::REKEY_BYTES;
        assert!(c.needs_rekey());
    }

    #[test]
    fn lookup_remote_does_not_remove_stored_state() {
        async_std::task::block_on(async {
            let mut w = Wave::listen_at(0).await.unwrap();
            let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();

            let mut r = w.lookup_remote(&addr).unwrap();
            r.status = Status::Encrypted;
            w.update_remote(&r);

            // Looking a remote up must leave the stored entry in place, so
            // that an error path cannot silently drop the session.
            let _ = w.lookup_remote(&addr).unwrap();
            assert_eq!(w.remote.len(), 1);
            assert_eq!(w.remote[&addr].status, Status::Encrypted);
        });
    }

    #[test]
    fn end_to_end_handshake_round_trip() {
        async_std::task::block_on(async {
            let mut server = Wave::listen_at(0).await.unwrap();
            let server_addr = server.socket.local_addr().unwrap();

            let handle = async_std::task::spawn(async move {
                let (addr, msg) = expect_soon("server receive", server.receive())
                    .await
                    .unwrap();
                assert_eq!(msg, b"ping");
                server.send(&addr, b"pong").await.unwrap();
            });

            let mut client = Wave::new().await.unwrap();
            let sa = client
                .connect(&format!("127.0.0.1:{}", server_addr.port()))
                .await
                .unwrap();
            client.send(&sa, b"ping").await.unwrap();
            let (_, reply) = expect_soon("client receive", client.receive())
                .await
                .unwrap();
            assert_eq!(reply, b"pong");

            handle.await;
        });
    }

    #[test]
    fn rekey_re_handshakes_transparently() {
        async_std::task::block_on(async {
            let mut server = Wave::listen_at(0).await.unwrap();
            let server_addr = server.socket.local_addr().unwrap();

            let handle = async_std::task::spawn(async move {
                let (_, first) = expect_soon("first receive", server.receive())
                    .await
                    .unwrap();
                assert_eq!(first, b"before");
                // Survives the peer's re-handshake and keeps delivering.
                let (_, second) = expect_soon("second receive", server.receive())
                    .await
                    .unwrap();
                assert_eq!(second, b"after");
            });

            let mut client = Wave::new().await.unwrap();
            let sa = client
                .connect(&format!("127.0.0.1:{}", server_addr.port()))
                .await
                .unwrap();
            client.send(&sa, b"before").await.unwrap();

            // Drive the send counter to the rekey limit, then send again:
            // send() must transparently re-handshake before transmitting.
            let mut r = client.lookup_remote(&sa).unwrap();
            r.crypto.as_mut().unwrap().tx_counter = Crypto::REKEY_MSGS;
            client.update_remote(&r);
            assert!(client.lookup_remote(&sa).unwrap().crypto.unwrap().needs_rekey());

            client.send(&sa, b"after").await.unwrap();

            // A fresh key means fresh counters.
            let after = client.lookup_remote(&sa).unwrap().crypto.unwrap();
            assert!(!after.needs_rekey());
            assert!(after.tx_counter < Crypto::REKEY_MSGS);

            handle.await;
        });
    }

    #[test]
    fn recv_raw_from_filters_by_source() {
        async_std::task::block_on(async {
            let mut w = Wave::listen_at(0).await.unwrap();
            let w_addr = w.socket.local_addr().unwrap();

            let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_a_addr = peer_a.local_addr().unwrap();
            let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

            // peer_b's packet arrives first but is not who we're waiting on.
            peer_b.send_to(b"from-b", w_addr).await.unwrap();
            peer_a.send_to(b"from-a", w_addr).await.unwrap();
            async_std::task::sleep(std::time::Duration::from_millis(50)).await;

            let data = w.recv_raw_from(&peer_a_addr).await.unwrap();
            assert_eq!(data, b"from-a");

            // peer_b's packet must be buffered for a later receive(), not
            // dropped or misattributed to peer_a's handshake/session.
            assert_eq!(w.pending.len(), 1);
            assert_eq!(w.pending[0].1, b"from-b");
        });
    }

    #[test]
    fn handshake_times_out_when_peer_goes_silent() {
        async_std::task::block_on(async {
            let mut server = Wave::listen_at(0).await.unwrap();
            server.set_handshake_timeout(TEST_TIMEOUT);
            let server_addr = server.socket.local_addr().unwrap();

            // A peer opens a handshake and then stops responding — a crash,
            // packet loss, or an attacker parking a receive() call forever.
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            peer.send_to(&handshake_opener(), server_addr).await.unwrap();

            let start = Instant::now();
            let result = server.receive().await;
            let elapsed = start.elapsed();

            assert!(result.is_err(), "a silent peer must not hang receive()");
            assert!(elapsed < TEST_CEILING, "receive() blocked for {elapsed:?}");
            assert!(
                server.remote.is_empty(),
                "the half-open session must not survive the failed handshake"
            );
        });
    }

    #[test]
    fn connect_times_out_when_peer_silent() {
        async_std::task::block_on(async {
            // A bound socket that never answers: connect() must give up
            // rather than block on the peer's public key indefinitely.
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer_addr = peer.local_addr().unwrap();

            let mut client = Wave::new().await.unwrap();
            client.set_handshake_timeout(TEST_TIMEOUT);

            let start = Instant::now();
            let result = client.connect(&peer_addr.to_string()).await;
            let elapsed = start.elapsed();

            assert!(result.is_err(), "a silent peer must not hang connect()");
            assert!(elapsed < TEST_CEILING, "connect() blocked for {elapsed:?}");
            assert!(
                client.remote.is_empty(),
                "the half-open session must not survive the failed handshake"
            );
        });
    }

    #[test]
    fn unrelated_traffic_does_not_extend_the_deadline() {
        async_std::task::block_on(async {
            let mut w = Wave::listen_at(0).await.unwrap();
            w.set_handshake_timeout(TEST_TIMEOUT);
            let w_addr = w.socket.local_addr().unwrap();

            // Nobody is listening here, so nothing ever arrives from it.
            let expected: SocketAddr = "127.0.0.1:9".parse().unwrap();

            // Meanwhile a third party trickles packets faster than the
            // timeout. If the deadline were per-read rather than per-wait,
            // each of these would reset it and the call would run for the
            // full flood duration (~1s) instead of expiring on schedule.
            let flood = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            async_std::task::spawn(async move {
                for _ in 0..40 {
                    let _ = flood.send_to(b"noise", w_addr).await;
                    async_std::task::sleep(Duration::from_millis(25)).await;
                }
            });

            let start = Instant::now();
            let result = w.recv_raw_from(&expected).await;
            let elapsed = start.elapsed();

            assert!(result.is_err());
            assert!(
                elapsed < Duration::from_millis(800),
                "unrelated traffic extended the deadline: waited {elapsed:?}"
            );
        });
    }
}
