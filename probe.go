package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/unix"
)

const (
	wgConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1    = "mac1----"
)

type ProbeResult struct {
	IP       string
	Port     int
	Sent     int
	Received int
	AvgRTTMs float64
	JitterMs float64
	LossPct  float64
}

func (p ProbeResult) Endpoint() string {
	return net.JoinHostPort(p.IP, strconv.Itoa(p.Port))
}

func hashBLAKE2s(data, key []byte) []byte {
	h, _ := blake2s.New256(key)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func hashBLAKE2s16(data, key []byte) []byte {
	h, _ := blake2s.New128(key)
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func hmacBLAKE2s(key, msg []byte) []byte {
	const blockSize = 64
	k := make([]byte, blockSize)
	if len(key) > blockSize {
		copy(k, hashBLAKE2s(key, nil))
	} else {
		copy(k, key)
	}
	ipad := make([]byte, blockSize)
	opad := make([]byte, blockSize)
	for i := 0; i < blockSize; i++ {
		ipad[i] = k[i] ^ 0x36
		opad[i] = k[i] ^ 0x5c
	}
	inner := hashBLAKE2s(append(ipad, msg...), nil)
	return hashBLAKE2s(append(opad, inner...), nil)
}

func kdf1(key, input []byte) []byte {
	mac := hmacBLAKE2s(key, input)
	return hmacBLAKE2s(mac, []byte{0x01})
}

func kdf2(key, input []byte) ([]byte, []byte) {
	t0 := hmacBLAKE2s(key, input)
	t1 := hmacBLAKE2s(t0, []byte{0x01})
	t2 := hmacBLAKE2s(t0, append(append([]byte{}, t1...), 0x02))
	return t1, t2
}

func tai64nNow() []byte {
	now := time.Now().UnixNano()
	sec := uint64(now/1_000_000_000) + 4611686018427387914
	nsec := uint32(now % 1_000_000_000)
	buf := make([]byte, 12)
	binary.BigEndian.PutUint64(buf[0:8], sec)
	binary.BigEndian.PutUint32(buf[8:12], nsec)
	return buf
}

func aeadEncrypt(key []byte, counter uint64, plaintext, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.LittleEndian.PutUint64(nonce[4:12], counter)
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func buildHandshakeInitiation(privB64, pubB64 string, senderIndex uint32) ([]byte, error) {
	clientPriv, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil || len(clientPriv) != 32 {
		return nil, errors.New("invalid WireGuard PrivateKey")
	}
	serverPub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubB64))
	if err != nil || len(serverPub) != 32 {
		return nil, errors.New("invalid WireGuard PublicKey")
	}
	clientPub, err := curve25519.X25519(clientPriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}

	ck := hashBLAKE2s([]byte(wgConstruction), nil)
	h := hashBLAKE2s(append(append([]byte{}, ck...), []byte(wgIdentifier)...), nil)
	h = hashBLAKE2s(append(append([]byte{}, h...), serverPub...), nil)

	ephPriv := make([]byte, 32)
	if _, err := rand.Read(ephPriv); err != nil {
		return nil, err
	}
	ephPub, err := curve25519.X25519(ephPriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}

	ck = kdf1(ck, ephPub)
	h = hashBLAKE2s(append(append([]byte{}, h...), ephPub...), nil)

	dhES, err := curve25519.X25519(ephPriv, serverPub)
	if err != nil {
		return nil, err
	}
	ck, k := kdf2(ck, dhES)
	encStatic, err := aeadEncrypt(k, 0, clientPub, h)
	if err != nil {
		return nil, err
	}
	h = hashBLAKE2s(append(append([]byte{}, h...), encStatic...), nil)

	dhSS, err := curve25519.X25519(clientPriv, serverPub)
	if err != nil {
		return nil, err
	}
	ck, k = kdf2(ck, dhSS)
	encTS, err := aeadEncrypt(k, 0, tai64nNow(), h)
	if err != nil {
		return nil, err
	}
	h = hashBLAKE2s(append(append([]byte{}, h...), encTS...), nil)

	msg := make([]byte, 0, 148)
	hdr := make([]byte, 8)
	hdr[0] = 1
	binary.LittleEndian.PutUint32(hdr[4:8], senderIndex)
	msg = append(msg, hdr...)
	msg = append(msg, ephPub...)
	msg = append(msg, encStatic...)
	msg = append(msg, encTS...)

	mac1Key := hashBLAKE2s(append([]byte(wgLabelMAC1), serverPub...), nil)
	mac1 := hashBLAKE2s16(msg, mac1Key)
	mac2 := make([]byte, 16)

	msg = append(msg, mac1...)
	msg = append(msg, mac2...)
	return msg, nil
}

func pacedDelay(base time.Duration, jitterPct int) time.Duration {
	if base <= 0 {
		return 0
	}
	if jitterPct <= 0 {
		return base
	}
	if jitterPct > 90 {
		jitterPct = 90
	}
	delta := float64(base) * (float64(jitterPct) / 100.0)
	maxSpan := int64(2 * delta)
	if maxSpan <= 0 {
		return base
	}
	nBig, err := rand.Int(rand.Reader, big.NewInt(maxSpan+1))
	if err != nil {
		return base
	}
	offset := float64(nBig.Int64()) - delta
	d := time.Duration(float64(base) + offset)
	if d < time.Millisecond {
		return time.Millisecond
	}
	return d
}

type udpShard struct {
	conn    net.PacketConn
	mu      sync.Mutex
	pending map[uint32]chan time.Time
}

func newReusePortUDPShard(ctx context.Context, network, addr string) (*udpShard, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	sh := &udpShard{
		conn:    pc,
		pending: make(map[uint32]chan time.Time),
	}
	go func() {
		buf := make([]byte, 256)
		for {
			n, _, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			now := time.Now()
			if n >= 12 && buf[0] == 2 {
				receiverIdx := binary.LittleEndian.Uint32(buf[8:12])
				sh.mu.Lock()
				ch, ok := sh.pending[receiverIdx]
				if ok {
					delete(sh.pending, receiverIdx)
				}
				sh.mu.Unlock()
				if ok {
					select {
					case ch <- now:
					default:
					}
				}
			}
		}
	}()
	return sh, nil
}

func runStage1Scan(
	ctx context.Context,
	ips []string,
	ports []int,
	privKey, pubKey string,
	concurrency, attempts int,
	timeout, interval time.Duration,
	jitterPct int,
	maxLoss, minRTTMs, maxRTTMs, maxJitterMs float64,
	enableIPv6 bool,
	onProgress func(done, total, anyReplies int),
) ([]ProbeResult, int, error) {
	shardCount := 4
	if concurrency < 4 {
		shardCount = 1
	}

	network := "udp4"
	listenAddr := "0.0.0.0:0"
	if enableIPv6 {
		network = "udp"
		listenAddr = "[::]:0"
	}

	shards := make([]*udpShard, 0, shardCount)
	for i := 0; i < shardCount; i++ {
		sh, err := newReusePortUDPShard(ctx, network, listenAddr)
		if err != nil {
			for _, created := range shards {
				_ = created.conn.Close()
			}
			return nil, 0, err
		}
		shards = append(shards, sh)
	}
	defer func() {
		for _, sh := range shards {
			_ = sh.conn.Close()
		}
	}()

	type target struct {
		ip   string
		port int
	}
	seen := make(map[string]struct{}, len(ips)*len(ports))
	targets := make([]target, 0, len(ips)*len(ports))
	for _, ip := range ips {
		for _, p := range ports {
			key := net.JoinHostPort(ip, strconv.Itoa(p))
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			targets = append(targets, target{ip: ip, port: p})
		}
	}

	bar := NewProgressBar(os.Stderr, "Stage 1", len(targets), 28)

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var resMu sync.Mutex
	results := make([]ProbeResult, 0, len(targets))
	var done int
	var anyReplies int

	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(tg target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			udpAddr, err := net.ResolveUDPAddr(network, net.JoinHostPort(tg.ip, strconv.Itoa(tg.port)))
			if err != nil {
				return
			}

			rtts := make([]float64, 0, attempts)
			for i := 0; i < attempts; i++ {
				if ctx.Err() != nil {
					break
				}
				nBig, _ := rand.Int(rand.Reader, big.NewInt(0x7FFFFFFE))
				senderIdx := uint32(nBig.Int64()) + 1
				pkt, err := buildHandshakeInitiation(privKey, pubKey, senderIdx)
				if err != nil {
					continue
				}
				sh := shards[int(senderIdx)%len(shards)]
				replyCh := make(chan time.Time, 1)
				sh.mu.Lock()
				sh.pending[senderIdx] = replyCh
				sh.mu.Unlock()

				t0 := time.Now()
				_, _ = sh.conn.WriteTo(pkt, udpAddr)

				timer := time.NewTimer(timeout)
				select {
				case t1 := <-replyCh:
					timer.Stop()
					rtts = append(rtts, float64(t1.Sub(t0).Microseconds())/1000.0)
				case <-timer.C:
					sh.mu.Lock()
					delete(sh.pending, senderIdx)
					sh.mu.Unlock()
				case <-ctx.Done():
					timer.Stop()
					sh.mu.Lock()
					delete(sh.pending, senderIdx)
					sh.mu.Unlock()
					return
				}

				delay := pacedDelay(interval, jitterPct)
				if delay > 0 && i < attempts-1 {
					ivTimer := time.NewTimer(delay)
					select {
					case <-ivTimer.C:
					case <-ctx.Done():
						ivTimer.Stop()
						return
					}
				}
			}

			resMu.Lock()
			done++
			if len(rtts) > 0 {
				anyReplies++
				var sumRTT, sumJitter float64
				for _, r := range rtts {
					sumRTT += r
				}
				avgRTT := sumRTT / float64(len(rtts))
				for i := 1; i < len(rtts); i++ {
					d := rtts[i] - rtts[i-1]
					if d < 0 {
						d = -d
					}
					sumJitter += d
				}
				var jitter float64
				if len(rtts) > 1 {
					jitter = sumJitter / float64(len(rtts)-1)
				}
				lossPct := 100.0 * (1.0 - float64(len(rtts))/float64(attempts))
				jitterOK := maxJitterMs <= 0 || jitter <= maxJitterMs
				if lossPct <= maxLoss && avgRTT >= minRTTMs && avgRTT <= maxRTTMs && jitterOK {
					results = append(results, ProbeResult{
						IP:       tg.ip,
						Port:     tg.port,
						Sent:     attempts,
						Received: len(rtts),
						AvgRTTMs: avgRTT,
						JitterMs: jitter,
						LossPct:  lossPct,
					})
				}
			}
			bar.Set(done)
			if onProgress != nil {
				onProgress(done, len(targets), anyReplies)
			}
			resMu.Unlock()
		}(t)
	}

	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].LossPct != results[j].LossPct {
			return results[i].LossPct < results[j].LossPct
		}
		if results[i].AvgRTTMs != results[j].AvgRTTMs {
			return results[i].AvgRTTMs < results[j].AvgRTTMs
		}
		return results[i].JitterMs < results[j].JitterMs
	})
	if ctx.Err() == nil {
		bar.Finish()
	}
	return results, anyReplies, ctx.Err()
}
