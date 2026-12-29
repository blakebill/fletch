use super::*;
use fletch::inbound::tun::stack::{PacketPool, SmolShardProbe, TunTxSink, VirtualIpDeviceProbe};
use std::collections::HashSet;

#[test]
fn vtx_consume_reuses_packet_pool_buffers_on_channel_sink() {
    let pool = Arc::new(PacketPool::new(64));
    let mut seed = Vec::new();
    let mut seeded_ptrs = HashSet::new();
    for _ in 0..40 {
        let b = Vec::with_capacity(2048);
        seeded_ptrs.insert(b.as_ptr() as usize);
        seed.push(b);
    }
    pool.push_batch(&mut seed);
    assert_eq!(pool.len(), 40);

    let (tx, _rx) = mpsc::channel(64);
    let mut dev = VirtualIpDeviceProbe::new(1500, TunTxSink::Channel(tx), Some(pool.clone()));

    // First transmit refills the local free list from PacketPool via pop_batch (32) and pops 1.
    let mut popped = Vec::new();
    for i in 0..32u8 {
        dev.transmit_packet(1400, |buf| {
            buf[0] = i;
            buf[1399] = i ^ 0xFF;
        });
        let pkt = dev.pop_tx().expect("packet queued in tx_q");
        assert_eq!(pkt.len(), 1400);
        assert_eq!(pkt[0], i);
        assert_eq!(pkt[1399], i ^ 0xFF);
        assert!(
            seeded_ptrs.contains(&(pkt.as_ptr() as usize)),
            "expected VTx::consume to reuse pooled buffer on packet {i}"
        );
        popped.push(pkt);
    }
    assert_eq!(dev.local_free_len(), 0);
    assert_eq!(pool.len(), 8);

    // Return the 32 buffers to PacketPool and verify subsequent transmit reuses them again.
    pool.push_batch(&mut popped);
    assert_eq!(pool.len(), 40);

    dev.transmit_packet(1500, |buf| {
        buf[0] = 0xAB;
        buf[1499] = 0xCD;
    });
    let pkt = dev.pop_tx().expect("packet queued after refill");
    assert_eq!(pkt.len(), 1500);
    assert_eq!(pkt[0], 0xAB);
    assert_eq!(pkt[1499], 0xCD);
    assert!(seeded_ptrs.contains(&(pkt.as_ptr() as usize)));
    assert_eq!(dev.local_free_len(), 31);

    // Non-pooled VirtualIpDevice (pool = None) continues to work without API breaks.
    let (tx_np, _rx_np) = mpsc::channel(8);
    let mut dev_np = VirtualIpDeviceProbe::new(1500, TunTxSink::Channel(tx_np), None);
    dev_np.transmit_packet(128, |buf| buf.fill(0x42));
    let np_pkt = dev_np.pop_tx().expect("non-pooled packet");
    assert_eq!(np_pkt, vec![0x42u8; 128]);
    assert_eq!(dev_np.local_free_len(), 0);

    // Oversized buffers (> MAX_POOLED_CAP = 16_384) must never be retained by PacketPool.
    let before = pool.len();
    let oversized_one = Vec::with_capacity(20_000);
    pool.recycle_one(oversized_one);
    assert_eq!(pool.len(), before);
    let mut oversized_batch = vec![Vec::with_capacity(20_000), Vec::with_capacity(32_768)];
    pool.push_batch(&mut oversized_batch);
    assert_eq!(pool.len(), before);
}

#[tokio::test(flavor = "current_thread")]
async fn smol_shard_drain_tx_recycles_dropped_packets_on_full_and_closed_channel() {
    init_crypto_provider();
    let tmp = tempfile::tempdir().unwrap();
    let cfg = parse_and_validate_yaml(
        r#"
mode: rule
log-level: silent
proxies:
  - { name: DIRECT, type: direct }
tun:
  enable: true
  mtu: 1500
rules:
  - MATCH,DIRECT
"#,
    )
    .unwrap();
    let tunnel = Tunnel::from_config(cfg.clone(), tmp.path()).unwrap();
    let pool = Arc::new(PacketPool::new(64));

    let (mut probe, mut out_rx, _sd) =
        SmolShardProbe::new_with_pool(&cfg.tun, tunnel, 1, Some(pool.clone()));

    // First packet fits in channel capacity 1.
    let mut p1 = Vec::with_capacity(2048);
    p1.extend_from_slice(&[1u8; 64]);
    probe.push_tx_packet_and_drain(p1);
    assert_eq!(pool.len(), 0);

    // Second packet fails try_send with Full and must be recycled to PacketPool.
    let mut p2 = Vec::with_capacity(2048);
    p2.extend_from_slice(&[2u8; 64]);
    let p2_ptr = p2.as_ptr() as usize;
    probe.push_tx_packet_and_drain(p2);
    assert_eq!(pool.len(), 1);

    // Drain the one queued packet and close the receiver.
    let recv1 = out_rx.try_recv().expect("first packet in channel");
    assert_eq!(recv1.len(), 64);
    drop(out_rx);

    // Third packet fails try_send with Closed and must also be recycled.
    let mut p3 = Vec::with_capacity(2048);
    p3.extend_from_slice(&[3u8; 64]);
    let p3_ptr = p3.as_ptr() as usize;
    probe.push_tx_packet_and_drain(p3);
    assert_eq!(pool.len(), 2);

    // Oversized packet dropped on Closed must NOT be pooled.
    let mut p_big = Vec::with_capacity(20_000);
    p_big.extend_from_slice(&[4u8; 64]);
    probe.push_tx_packet_and_drain(p_big);
    assert_eq!(pool.len(), 2);

    // Popped buffers from pool are cleared to length 0 and match the recycled allocations.
    let mut out = Vec::new();
    pool.pop_batch(&mut out, 8);
    assert_eq!(out.len(), 2);
    let ptrs: HashSet<usize> = out.iter().map(|b| b.as_ptr() as usize).collect();
    assert!(ptrs.contains(&p2_ptr));
    assert!(ptrs.contains(&p3_ptr));
    assert!(out.iter().all(|b| b.is_empty()));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_tun_rx_uninit_read_ewouldblock_and_mtu_growth() {
    use fletch::inbound::tun::read_fd_uninit;
    use std::fs::File;
    use std::io::ErrorKind;
    use std::os::fd::{AsRawFd, FromRawFd};

    let mut sv = [-1 as libc::c_int; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0, "socketpair failed");
    let tx_file = unsafe { File::from_raw_fd(sv[0]) };
    let rx_file = unsafe { File::from_raw_fd(sv[1]) };

    // 1. Read into uninitialized spare capacity without zero-filling tail bytes.
    let payload_1500: Vec<u8> = (0..1500usize)
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    let sent = unsafe {
        libc::write(
            tx_file.as_raw_fd(),
            payload_1500.as_ptr().cast(),
            payload_1500.len(),
        )
    };
    assert_eq!(sent as usize, payload_1500.len());

    let mut pkt = vec![0xAAu8; 2048];
    pkt.clear();
    let n = read_fd_uninit(rx_file.as_raw_fd(), &mut pkt, 2048).expect("read 1500B packet");
    assert_eq!(n, 1500);
    assert_eq!(pkt, payload_1500);
    // Verify tail bytes in spare capacity were NOT zero-filled before read.
    let tail_untouched = pkt
        .spare_capacity_mut()
        .iter()
        .all(|b| unsafe { b.assume_init() } == 0xAA);
    assert!(tail_untouched, "spare capacity beyond read len was zeroed");

    // 2. EWOULDBLOCK leaves pkt at length 0 and does not touch spare capacity memory.
    pkt.clear();
    pkt.resize(2048, 0x5A);
    pkt.clear();
    let err = read_fd_uninit(rx_file.as_raw_fd(), &mut pkt, 2048)
        .expect_err("empty non-blocking socketpair should return EWOULDBLOCK");
    assert_eq!(err.kind(), ErrorKind::WouldBlock);
    assert_eq!(pkt.len(), 0);
    let untouched_on_wb = pkt
        .spare_capacity_mut()
        .iter()
        .all(|b| unsafe { b.assume_init() } == 0x5A);
    assert!(
        untouched_on_wb,
        "EWOULDBLOCK path must not zero or touch buffer memory"
    );

    // 3. MTU growth above initial capacity (2048 -> 9064) reserves and reads full 9000B packet.
    let payload_9000: Vec<u8> = (0..9000usize)
        .map(|i| ((i * 17 + 3) & 0xFF) as u8)
        .collect();
    let sent_big = unsafe {
        libc::write(
            tx_file.as_raw_fd(),
            payload_9000.as_ptr().cast(),
            payload_9000.len(),
        )
    };
    assert_eq!(sent_big as usize, payload_9000.len());

    let mut small_pkt = Vec::with_capacity(2048);
    let n_big =
        read_fd_uninit(rx_file.as_raw_fd(), &mut small_pkt, 9064).expect("read 9000B packet");
    assert_eq!(n_big, 9000);
    assert!(small_pkt.capacity() >= 9064);
    assert_eq!(small_pkt, payload_9000);

    // 4. EOF (Ok(0)) on a closed pipe leaves pkt at length 0.
    let mut pipe_fds = [-1 as libc::c_int; 2];
    assert_eq!(
        unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
        0
    );
    let pipe_r = unsafe { File::from_raw_fd(pipe_fds[0]) };
    let pipe_w = unsafe { File::from_raw_fd(pipe_fds[1]) };
    drop(pipe_w);
    small_pkt.clear();
    let n_eof = read_fd_uninit(pipe_r.as_raw_fd(), &mut small_pkt, 2048).expect("EOF read");
    assert_eq!(n_eof, 0);
    assert_eq!(small_pkt.len(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn linux_tun_writer_batches_and_recycles_to_packet_pool() {
    use fletch::inbound::tun::run_linux_tun_writer;
    use std::fs::File;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::sync::atomic::AtomicBool;
    use tokio::io::unix::AsyncFd;

    let mut sv = [-1 as libc::c_int; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0, "socketpair failed");
    let writer_file = unsafe { File::from_raw_fd(sv[0]) };
    let peer_file = unsafe { File::from_raw_fd(sv[1]) };
    // SAFETY: `writer_file` owns a valid open non-blocking socketpair fd and is not closed while owned by `AsyncFd`.
    let afd = Arc::new(unsafe { AsyncFd::register(writer_file) }.expect("AsyncFd on socketpair"));

    let pool = Arc::new(PacketPool::new(2048));
    let (tx_out, tx_rx) = mpsc::channel::<Vec<u8>>(128);
    let stop = Arc::new(AtomicBool::new(false));
    let sd = CancellationToken::new();

    let writer = tokio::spawn(run_linux_tun_writer(
        afd,
        tx_rx,
        pool.clone(),
        stop.clone(),
        sd.clone(),
    ));

    // Send 40 normal packets (> RX_FLUSH=32 to exercise both mid-stream batch flush and idle flush)
    // plus 1 oversized packet (> MAX_POOLED_CAP) that must not be retained in PacketPool.
    let mut expected_ptrs = HashSet::new();
    for i in 0..40usize {
        let mut pkt = Vec::with_capacity(2048);
        expected_ptrs.insert(pkt.as_ptr() as usize);
        pkt.resize(1500, (i & 0xFF) as u8);
        pkt[0] = (i & 0xFF) as u8;
        pkt[1499] = ((i * 7) & 0xFF) as u8;
        tx_out.send(pkt).await.unwrap();
    }
    let mut oversized = Vec::with_capacity(20_000);
    oversized.extend_from_slice(&[0xEEu8; 100]);
    tx_out.send(oversized).await.unwrap();

    // Read all 41 packets from the peer side and verify exact bytes.
    let mut recv_buf = vec![0u8; 2048];
    for i in 0..41usize {
        let deadline = Instant::now() + Duration::from_secs(2);
        let n = loop {
            let rc = unsafe {
                libc::read(
                    peer_file.as_raw_fd(),
                    recv_buf.as_mut_ptr().cast(),
                    recv_buf.len(),
                )
            };
            if rc >= 0 {
                break rc as usize;
            }
            let err = std::io::Error::last_os_error();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            assert!(
                Instant::now() < deadline,
                "timed out waiting for packet {i}"
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        if i < 40 {
            assert_eq!(n, 1500);
            assert_eq!(recv_buf[0], (i & 0xFF) as u8);
            assert_eq!(recv_buf[1499], ((i * 7) & 0xFF) as u8);
        } else {
            assert_eq!(n, 100);
            assert!(recv_buf[..100].iter().all(|&b| b == 0xEE));
        }
    }

    // Wait for all 40 normal buffers to be flushed back to PacketPool (oversized excluded).
    let deadline = Instant::now() + Duration::from_secs(2);
    while pool.len() < 40 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        pool.len(),
        40,
        "writer task must return all 40 normal buffers and exclude the oversized buffer"
    );

    let mut recycled = Vec::new();
    pool.pop_batch(&mut recycled, 64);
    assert_eq!(recycled.len(), 40);
    for b in &recycled {
        assert!(b.is_empty(), "recycled buffer must be cleared to len 0");
        assert!(expected_ptrs.contains(&(b.as_ptr() as usize)));
    }

    sd.cancel();
    drop(tx_out);
    tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("writer task exits promptly")
        .expect("writer task join ok");
}
