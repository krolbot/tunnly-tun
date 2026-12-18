// SPDX-License-Identifier: Apache-2.0
package xray

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

// validateXHTTPSettings admits the SDK-owned HTTP/2 subset only. The native
// helpers below retain the request metadata that this subset supports.
func validateXHTTPSettings(cfg *splithttp.Config) error {
	if cfg == nil {
		return configError("XHTTP settings")
	}
	switch cfg.Mode {
	case "", "auto", "packet-up", "stream-up", "stream-one":
	default:
		return unsupported("XHTTP mode")
	}
	if cfg.DownloadSettings != nil {
		return unsupported("XHTTP download settings")
	}
	if len(cfg.H2Params) != 0 {
		return unsupported("XHTTP HTTP/2 settings")
	}
	if size := cfg.GetNormalizedScMaxEachPostBytes(); size.From <= 0 || size.To < size.From || size.To > 16<<20 {
		return unsupported("XHTTP upload size range")
	}
	if interval := cfg.GetNormalizedScMinPostsIntervalMs(); interval.From < -1 || interval.To < interval.From {
		return unsupported("XHTTP upload interval")
	}
	// Padding is built in memory on every request.
	if pad := cfg.XPaddingBytes; pad != nil && (pad.From < 0 || pad.To < pad.From || pad.To > 64<<10) {
		return unsupported("XHTTP padding range")
	}
	if mux := cfg.Xmux; mux != nil {
		for _, limit := range []*splithttp.RangeConfig{mux.MaxConnections, mux.MaxConcurrency, mux.CMaxReuseTimes, mux.HMaxRequestTimes, mux.HMaxReusableSecs} {
			if limit != nil && (limit.From < 0 || limit.To < limit.From) {
				return unsupported("XHTTP XMUX range")
			}
		}
		if mux.HKeepAlivePeriod < -1 || mux.HKeepAlivePeriod > int64((1<<63-1)/time.Second) {
			return unsupported("XHTTP XMUX keepalive")
		}
	}
	return nil
}

type xhttpTransport struct {
	cfg  *splithttp.Config
	dest xnet.Destination
	url  url.URL

	xmux    *splithttp.XmuxManager
	clients map[*xhttpClient]struct{}

	mu        sync.Mutex
	conns     map[*xhttpConn]struct{}
	closed    bool
	workers   sync.WaitGroup
	closeOnce sync.Once
}

// newXHTTPTransport owns all HTTP/2 pools for one runtime outbound. dial must create
// the already protected raw TCP connection to dest; this transport never dials
// names or addresses itself.
func newXHTTPTransport(cfg *splithttp.Config, dest xnet.Destination, tlsConfig *tls.Config, dial func(context.Context) (net.Conn, error), fingerprint string) (*xhttpTransport, error) {
	if err := validateXHTTPSettings(cfg); err != nil {
		return nil, err
	}
	if tlsConfig == nil || dial == nil || dest.Network != xnet.Network_TCP || dest.Address == nil || dest.Port == 0 {
		return nil, unsupported("XHTTP requires TLS over TCP")
	}
	if !managedH2ALPN(tlsConfig.NextProtos, true) {
		return nil, unsupported("XHTTP requires HTTP/2 ALPN")
	}
	tlsConfig = tlsConfig.Clone()
	if len(tlsConfig.NextProtos) == 0 {
		tlsConfig.NextProtos = []string{"h2"}
	}
	if !supportedXHTTPFingerprint(fingerprint) {
		return nil, unsupported("TLS fingerprint")
	}
	tlsClient := func(raw net.Conn) net.Conn { return xraytls.Client(raw, tlsConfig) }
	if fingerprint != "" && fingerprint != "unsafe" {
		preset := xraytls.GetFingerprint(fingerprint)
		if preset == nil {
			return nil, unsupported("TLS fingerprint")
		}
		tlsClient = func(raw net.Conn) net.Conn { return xraytls.UClient(raw, tlsConfig, preset) }
	}

	host := cfg.Host
	if host == "" {
		host = tlsConfig.ServerName
	}
	if host == "" {
		host = dest.Address.String()
	}
	if strings.Count(host, ":") > 1 && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	u := url.URL{Scheme: "https", Host: host, Path: cfg.GetNormalizedPath(), RawQuery: cfg.GetNormalizedQuery()}
	t := &xhttpTransport{cfg: cfg, dest: dest, url: u, clients: make(map[*xhttpClient]struct{}), conns: make(map[*xhttpConn]struct{})}
	muxConfig := cfg.GetXmux()
	keepalive := xnet.ChromeH2KeepAlivePeriod
	if muxConfig != nil && muxConfig.HKeepAlivePeriod != 0 {
		keepalive = max(0, time.Duration(muxConfig.HKeepAlivePeriod)*time.Second)
	}
	t.xmux = splithttp.NewXmuxManager(splithttp.XmuxConfig{
		MaxConcurrency:   muxConfig.GetMaxConcurrency(),
		MaxConnections:   muxConfig.GetMaxConnections(),
		CMaxReuseTimes:   muxConfig.GetCMaxReuseTimes(),
		HMaxRequestTimes: muxConfig.GetHMaxRequestTimes(),
		HMaxReusableSecs: muxConfig.GetHMaxReusableSecs(),
		HKeepAlivePeriod: muxConfig.GetHKeepAlivePeriod(),
	}, func() splithttp.XmuxConn {
		// The manager calls this only under t.mu.
		for client := range t.clients {
			if client.IsClosed() {
				delete(t.clients, client)
			}
		}
		client := &xhttpClient{}
		transport := &http2.Transport{
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				if client.IsClosed() {
					return nil, net.ErrClosed
				}
				conn, err := dialH2TLSClient(ctx, dial, tlsClient)
				if err == nil && client.IsClosed() {
					_ = conn.Close()
					return nil, net.ErrClosed
				}
				return conn, err
			},
			IdleConnTimeout: 90 * time.Second,
			ReadIdleTimeout: keepalive,
		}
		client.http = &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		t.clients[client] = struct{}{}
		return client
	})
	return t, nil
}

type xhttpClient struct {
	http   *http.Client
	closed atomic.Bool
}

func (c *xhttpClient) IsClosed() bool { return c.closed.Load() }

func (c *xhttpClient) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.http.CloseIdleConnections()
	}
	return nil
}

func (t *xhttpTransport) Dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	connCtx, cancel := context.WithCancel(ctx)
	mode := t.cfg.Mode
	if mode == "" || mode == "auto" {
		mode = "packet-up"
	}
	conn := &xhttpConn{transport: t, ctx: connCtx, cancel: cancel, remote: xhttpAddr(t.dest.String()), reader: &xhttpDelayedReader{ready: make(chan struct{})}}
	conn.initialPool = t.xmux.GetXmuxClient(connCtx)
	conn.initialPool.AddRunning()
	conn.initialPool.LeftRequests.Add(-1)
	conn.uploadPool = conn.initialPool
	if mode != "stream-one" {
		conn.session = t.cfg.GenerateSessionID()
	}
	t.conns[conn] = struct{}{}
	switch mode {
	case "packet-up":
		conn.packetLimit = int(pickXHTTPRange(t.cfg.GetNormalizedScMaxEachPostBytes()))
		conn.write = conn.postPacket
		t.startWorker(func() { conn.openResponse(http.MethodGet, nil) })
	case "stream-up":
		reader, writer := io.Pipe()
		conn.writer, conn.write = writer, writer.Write
		t.startWorker(func() { conn.openResponse(http.MethodGet, nil) })
		t.startWorker(func() { conn.openUpload(reader) })
	case "stream-one":
		reader, writer := io.Pipe()
		conn.writer, conn.write = writer, writer.Write
		t.startWorker(func() { conn.openResponse(t.cfg.GetNormalizedUplinkHTTPMethod(), reader) })
	}
	t.mu.Unlock()
	return conn, nil
}

// startWorker is called only with admission locked, before Close can wait.
func (t *xhttpTransport) startWorker(run func()) {
	t.workers.Go(run)
}

func (t *xhttpTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		conns := make([]*xhttpConn, 0, len(t.conns))
		for conn := range t.conns {
			conns = append(conns, conn)
		}
		t.mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		t.workers.Wait()
		for client := range t.clients {
			_ = client.Close()
		}
		t.clients = nil
		t.xmux = nil
	})
	return nil
}

func (t *xhttpTransport) remove(conn *xhttpConn) {
	t.mu.Lock()
	delete(t.conns, conn)
	conn.initialPool.DoneRunning()
	if conn.uploadPool != conn.initialPool {
		conn.uploadPool.DoneRunning()
	}
	t.mu.Unlock()
}

type xhttpConn struct {
	transport   *xhttpTransport
	ctx         context.Context
	cancel      context.CancelFunc
	initialPool *splithttp.XmuxClient
	uploadPool  *splithttp.XmuxClient // under transport.mu

	writeMu     sync.Mutex
	reader      *xhttpDelayedReader
	writer      *io.PipeWriter
	write       func([]byte) (int, error)
	session     string
	seq         uint64
	packetLimit int
	lastPacket  time.Time
	remote      net.Addr
	once        sync.Once
}

// Keep the initial pool leased for the downstream response. Packet writes
// rotate their upload pool only between requests; they are serialized by writeMu.
func (c *xhttpConn) doUpload(req *http.Request) (*http.Response, error) {
	t := c.transport
	t.mu.Lock()
	if t.closed || c.ctx.Err() != nil {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	pool := c.uploadPool
	if pool.XmuxConn.IsClosed() || pool.LeftRequests.Load() <= 0 || (!pool.UnreusableAt.IsZero() && !time.Now().Before(pool.UnreusableAt)) {
		if pool != c.initialPool {
			pool.DoneRunning()
		}
		pool = t.xmux.GetXmuxClient(c.ctx)
		pool.AddRunning()
		c.uploadPool = pool
	}
	pool.LeftRequests.Add(-1)
	t.mu.Unlock()
	return pool.XmuxConn.(*xhttpClient).http.Do(req)
}

func (c *xhttpConn) openResponse(method string, body io.Reader) {
	req, err := http.NewRequestWithContext(c.ctx, method, c.transport.url.String(), body)
	if err == nil {
		c.transport.cfg.FillStreamRequest(req, c.session, "")
		var resp *http.Response
		resp, err = c.initialPool.XmuxConn.(*xhttpClient).http.Do(req)
		if err == nil {
			if resp.StatusCode == http.StatusOK && c.reader.set(resp.Body, nil) {
				return
			}
			_ = resp.Body.Close()
			err = fmt.Errorf("XHTTP response status %d", resp.StatusCode)
		}
	}
	c.reader.set(nil, err)
	c.cancel()
}

func (c *xhttpConn) openUpload(body *io.PipeReader) {
	req, err := http.NewRequestWithContext(c.ctx, c.transport.cfg.GetNormalizedUplinkHTTPMethod(), c.transport.url.String(), body)
	if err == nil {
		c.transport.cfg.FillStreamRequest(req, c.session, "")
		resp, requestErr := c.doUpload(req)
		if requestErr == nil {
			if resp.StatusCode == http.StatusOK {
				_, _ = io.Copy(io.Discard, resp.Body)
			}
			_ = resp.Body.Close()
		}
	}
	_ = body.Close()
	c.cancel()
}

func (c *xhttpConn) postPacket(data []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	t := c.transport
	t.mu.Lock()
	if t.closed || c.ctx.Err() != nil {
		t.mu.Unlock()
		return 0, net.ErrClosed
	}
	t.workers.Add(1)
	t.mu.Unlock()
	defer t.workers.Done()
	written := 0
	for written < len(data) {
		end := written + min(c.packetLimit, len(data)-written)
		if err := c.waitPacketInterval(); err != nil {
			return written, err
		}
		if err := c.post(data[written:end]); err != nil {
			c.cancel()
			return written, err
		}
		written = end
	}
	return written, nil
}

func pickXHTTPRange(r *splithttp.RangeConfig) int32 {
	return int32(crypto.RandBetween(int64(r.From), int64(r.To)))
}

func (c *xhttpConn) waitPacketInterval() error {
	interval := c.transport.cfg.GetNormalizedScMinPostsIntervalMs()
	if interval.From > 0 && !c.lastPacket.IsZero() {
		after := time.Duration(pickXHTTPRange(interval))*time.Millisecond - time.Since(c.lastPacket)
		if after > 0 {
			timer := time.NewTimer(after)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-c.ctx.Done():
				return c.ctx.Err()
			}
		}
	}
	c.lastPacket = time.Now()
	return c.ctx.Err()
}

func (c *xhttpConn) post(data []byte) error {
	req, err := http.NewRequestWithContext(c.ctx, c.transport.cfg.GetNormalizedUplinkHTTPMethod(), c.transport.url.String(), nil)
	if err != nil {
		return err
	}
	if err := c.transport.cfg.FillPacketRequest(req, c.session, fmt.Sprintf("%d", c.seq), buf.MultiBuffer{buf.FromBytes(data)}); err != nil {
		return err
	}
	c.seq++
	resp, err := c.doUpload(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("XHTTP upload status %d", resp.StatusCode)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	return err
}

func (c *xhttpConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *xhttpConn) Write(p []byte) (int, error) {
	return c.write(p)
}

func (c *xhttpConn) Close() error {
	c.once.Do(func() {
		c.cancel()
		if c.writer != nil {
			_ = c.writer.Close()
		}
		_ = c.reader.Close()
		c.transport.remove(c)
	})
	return nil
}

func (c *xhttpConn) LocalAddr() net.Addr              { return xhttpAddr("xhttp") }
func (c *xhttpConn) RemoteAddr() net.Addr             { return c.remote }
func (c *xhttpConn) SetDeadline(time.Time) error      { return nil }
func (c *xhttpConn) SetReadDeadline(time.Time) error  { return nil }
func (c *xhttpConn) SetWriteDeadline(time.Time) error { return nil }

type xhttpDelayedReader struct {
	ready chan struct{}
	once  sync.Once
	mu    sync.Mutex
	body  io.ReadCloser
	err   error
}

func (r *xhttpDelayedReader) set(body io.ReadCloser, err error) bool {
	set := false
	r.once.Do(func() {
		set = true
		r.mu.Lock()
		r.body, r.err = body, err
		r.mu.Unlock()
		close(r.ready)
	})
	return set
}

func (r *xhttpDelayedReader) Read(p []byte) (int, error) {
	<-r.ready
	r.mu.Lock()
	body, err := r.body, r.err
	r.mu.Unlock()
	if body == nil {
		if err == nil {
			err = io.ErrClosedPipe
		}
		return 0, err
	}
	return body.Read(p)
}

func (r *xhttpDelayedReader) Close() error {
	r.set(nil, net.ErrClosed)
	r.mu.Lock()
	body := r.body
	r.mu.Unlock()
	if body != nil {
		return body.Close()
	}
	return nil
}

type xhttpAddr string

func (a xhttpAddr) Network() string { return "tcp" }
func (a xhttpAddr) String() string  { return string(a) }

var _ net.Conn = (*xhttpConn)(nil)
var _ io.Closer = (*xhttpTransport)(nil)
