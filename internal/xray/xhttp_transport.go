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

	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/splithttp"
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
	// The native parser injects default XMUX settings even when absent.
	// Explicit XMUX settings are rejected by the raw profile validator.
	if cfg.NoSSEHeader || cfg.ScMaxBufferedPosts != 0 || len(cfg.H2Params) != 0 || cfg.ServerMaxHeaderBytes != 0 {
		return unsupported("XHTTP server-only settings")
	}
	return nil
}

type xhttpTransport struct {
	cfg  *splithttp.Config
	dest xnet.Destination
	url  url.URL

	client    *http.Client
	transport *http2.Transport

	mu        sync.Mutex
	conns     map[*xhttpConn]struct{}
	closed    bool
	workers   sync.WaitGroup
	closeOnce sync.Once
}

// newXHTTPTransport creates one runtime-owned HTTP/2 pool. dial must create
// the already protected raw TCP connection to dest; this transport never dials
// names or addresses itself.
func newXHTTPTransport(cfg *splithttp.Config, dest xnet.Destination, tlsConfig *tls.Config, dial func(context.Context) (net.Conn, error)) (*xhttpTransport, error) {
	if err := validateXHTTPSettings(cfg); err != nil {
		return nil, err
	}
	if tlsConfig == nil || dial == nil || dest.Network != xnet.Network_TCP || dest.Address == nil || dest.Port == 0 {
		return nil, unsupported("XHTTP requires TLS over TCP")
	}
	if len(tlsConfig.NextProtos) != 0 && (len(tlsConfig.NextProtos) != 1 || tlsConfig.NextProtos[0] != "h2") {
		return nil, unsupported("XHTTP requires HTTP/2 ALPN")
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.NextProtos = []string{"h2"}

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
	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
			return dialH2TLS(ctx, tlsConfig, dial)
		},
		IdleConnTimeout: 90 * time.Second,
	}
	return &xhttpTransport{
		cfg: cfg, dest: dest, url: u, transport: transport,
		client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		conns:  make(map[*xhttpConn]struct{}),
	}, nil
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
	if mode != "stream-one" {
		conn.session = t.cfg.GenerateSessionID()
	}
	t.conns[conn] = struct{}{}
	switch mode {
	case "packet-up":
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
		t.transport.CloseIdleConnections()
	})
	return nil
}

func (t *xhttpTransport) remove(conn *xhttpConn) {
	t.mu.Lock()
	delete(t.conns, conn)
	t.mu.Unlock()
}

type xhttpConn struct {
	transport *xhttpTransport
	ctx       context.Context
	cancel    context.CancelFunc

	writeMu sync.Mutex
	reader  *xhttpDelayedReader
	writer  *io.PipeWriter
	write   func([]byte) (int, error)
	session string
	seq     uint64
	remote  net.Addr
	once    sync.Once
}

func (c *xhttpConn) openResponse(method string, body io.Reader) {
	req, err := http.NewRequestWithContext(c.ctx, method, c.transport.url.String(), body)
	if err == nil {
		c.transport.cfg.FillStreamRequest(req, c.session, "")
		var resp *http.Response
		resp, err = c.transport.client.Do(req)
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
		resp, requestErr := c.transport.client.Do(req)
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
	limit := int(c.transport.cfg.GetNormalizedScMaxEachPostBytes().From)
	written := 0
	for written < len(data) {
		end := written + min(limit, len(data)-written)
		if err := c.post(data[written:end]); err != nil {
			c.cancel()
			return written, err
		}
		written = end
	}
	return written, nil
}

func (c *xhttpConn) post(data []byte) error {
	req, err := http.NewRequestWithContext(c.ctx, c.transport.cfg.GetNormalizedUplinkHTTPMethod(), c.transport.url.String(), nil)
	if err != nil {
		return err
	}
	if err := c.transport.cfg.FillPacketRequest(req, c.session, fmt.Sprintf("%d", c.seq), buf.MergeBytes(nil, data)); err != nil {
		return err
	}
	c.seq++
	resp, err := c.transport.client.Do(req)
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
