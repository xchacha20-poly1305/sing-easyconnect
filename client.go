package easyconnect

import (
	"cmp"
	"context"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	DefaultMTU = 1400

	defaultKeepAliveInterval       = time.Second // from official
	defaultKeepAliveTimeout        = 30 * time.Second
	defaultDataChannelTimeout      = 30 * time.Second
	defaultReconnectTimeout        = 300 * time.Second
	defaultDataPacketQueueCapacity = 32
	minimumConfiguredMTU           = 576
)

type Client struct {
	options ClientOptions
	// created stands in for the launch of the reference client, which is one
	// VPN client per process.
	created time.Time
	// queueLength is options.QueueLength narrowed once, because every queue in
	// the client and in its sessions is sized from it.
	queueLength   int
	serverURL     *url.URL
	httpTransport *http.Transport
	tunnel        *tunnelPublisher

	droppedOutgoingDataPackets atomic.Uint64

	lifecycleAccess  sync.Mutex
	started          bool
	closed           bool
	resumed          chan struct{}
	terminalError    error
	currentSession   clientSession
	publishedSession clientSession
	stateChanged     chan struct{}
	supervisorCancel context.CancelFunc
	supervisorDone   chan struct{}
	closeOnce        sync.Once
	closeErr         error
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.Server == "" {
		return nil, ErrMissingServer
	}
	if options.Username == "" || options.Password == "" {
		return nil, ErrMissingCredentials
	}
	if options.Device == "" {
		return nil, ErrMissingDevice
	}
	options = options.Clone()
	options.Language = cmp.Or(options.Language, defaultLanguage)
	if options.KeepAliveInterval <= 0 {
		options.KeepAliveInterval = defaultKeepAliveInterval
	}
	if options.KeepAliveTimeout <= 0 {
		options.KeepAliveTimeout = defaultKeepAliveTimeout
	}
	if options.DataChannelTimeout <= 0 {
		options.DataChannelTimeout = defaultDataChannelTimeout
	}
	if options.DataChannelKeepAliveInterval < 0 {
		return nil, E.New("data channel keepalive interval cannot be negative")
	}
	if options.DataChannelKeepAliveTimeout < 0 {
		return nil, E.New("data channel keepalive timeout cannot be negative")
	}
	if options.DataChannelKeepAliveTimeout > 0 && options.DataChannelKeepAliveInterval == 0 {
		return nil, E.New("data channel keepalive timeout requires an interval")
	}
	options.ReconnectTimeout = cmp.Or(options.ReconnectTimeout, defaultReconnectTimeout)
	if options.ReconnectTimeout < 0 {
		return nil, E.New("reconnect timeout cannot be negative")
	}
	if options.MTU != 0 && options.MTU < minimumConfiguredMTU {
		options.MTU = minimumConfiguredMTU
	}
	options.QueueLength = cmp.Or(options.QueueLength, defaultDataPacketQueueCapacity)
	if uint64(options.QueueLength) > math.MaxInt {
		return nil, E.New("packet queue length exceeds platform limit")
	}
	queueLength := int(options.QueueLength)
	serverURL, err := parseServerURL(options.Server)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := buildClientTLS(options)
	if err != nil {
		return nil, err
	}
	return &Client{
		options:       options,
		created:       time.Now(),
		queueLength:   queueLength,
		serverURL:     serverURL,
		httpTransport: newHTTPTransport(options.Dialer, tlsConfig),
		tunnel:        newTunnelPublisher(options.OnTunnelEvent),
		stateChanged:  make(chan struct{}),
	}, nil
}

func (c *Client) Start() error {
	c.lifecycleAccess.Lock()
	if c.started {
		c.lifecycleAccess.Unlock()
		return nil
	}
	if c.closed {
		c.lifecycleAccess.Unlock()
		return ErrClientClosed
	}
	supervisorContext, cancelSupervisor := context.WithCancel(c.options.Context)
	c.supervisorCancel = cancelSupervisor
	c.supervisorDone = make(chan struct{})
	c.started = true
	c.lifecycleAccess.Unlock()
	if c.tunnel.onEvent != nil {
		go c.tunnel.dispatch(c.finishSupervisor)
	}
	go c.runSupervisor(supervisorContext)
	return nil
}

// RestartSession drops the established tunnel and authenticates again.
func (c *Client) RestartSession() {
	c.lifecycleAccess.Lock()
	session := c.currentSession
	c.lifecycleAccess.Unlock()
	c.httpTransport.CloseIdleConnections()
	if session != nil {
		session.Fail(E.New("session restart requested"))
	}
}

func (c *Client) Suspend() {
	c.lifecycleAccess.Lock()
	if c.resumed != nil || c.closed {
		c.lifecycleAccess.Unlock()
		return
	}
	c.resumed = make(chan struct{})
	session := c.publishedSession
	c.lifecycleAccess.Unlock()
	c.httpTransport.CloseIdleConnections()
	if session != nil {
		session.Fail(ErrClientSuspended)
	}
}

func (c *Client) Resume() {
	c.lifecycleAccess.Lock()
	if c.resumed != nil {
		close(c.resumed)
		c.resumed = nil
	}
	c.lifecycleAccess.Unlock()
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.lifecycleAccess.Lock()
		stateChanged := c.stateChanged
		terminalError := c.terminalError
		closed := c.closed
		ready := c.currentSession != nil && c.publishedSession == c.currentSession && c.currentSession.Ready()
		c.lifecycleAccess.Unlock()
		if terminalError != nil {
			return terminalError
		}
		if closed {
			return ErrClientClosed
		}
		if ready {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stateChanged:
		}
	}
}

func (c *Client) Ready() bool {
	return c.readySession() != nil
}

func (c *Client) ReadDataPacket(ctx context.Context) ([]byte, error) {
	packetBuffer, err := c.ReadDataPacketBuffer(ctx)
	if err != nil {
		return nil, err
	}
	payload := slices.Clone(packetBuffer.Bytes())
	packetBuffer.Release()
	return payload, nil
}

func (c *Client) ReadDataPackets(ctx context.Context) ([]*buf.Buffer, error) {
	first, incoming, err := c.readDataPacket(ctx)
	if err != nil {
		return nil, err
	}
	packets := make([]*buf.Buffer, 1, 1+len(incoming))
	packets[0] = first
	for len(packets) < cap(packets) {
		select {
		case packet := <-incoming:
			packets = append(packets, packet)
		default:
			return packets, nil
		}
	}
	return packets, nil
}

func (c *Client) ReadDataPacketBuffer(ctx context.Context) (*buf.Buffer, error) {
	packetBuffer, _, err := c.readDataPacket(ctx)
	return packetBuffer, err
}

func (c *Client) readDataPacket(ctx context.Context) (*buf.Buffer, <-chan *buf.Buffer, error) {
	for {
		c.lifecycleAccess.Lock()
		stateChanged := c.stateChanged
		terminalError := c.terminalError
		closed := c.closed
		var incoming <-chan *buf.Buffer
		if c.publishedSession != nil {
			incoming = c.publishedSession.Incoming()
		}
		c.lifecycleAccess.Unlock()
		if terminalError != nil {
			return nil, nil, terminalError
		}
		if closed {
			return nil, nil, ErrClientClosed
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-stateChanged:
		case packet := <-incoming:
			return packet, incoming, nil
		}
	}
}

func (c *Client) WriteDataPacket(packet []byte) error {
	return c.WriteDataPacketBuffers([]*buf.Buffer{newPacketBufferFrom(packet)})
}

func (c *Client) WriteDataPackets(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	return c.WriteDataPacketBuffers(newPacketBuffersFrom(packets))
}

func (c *Client) WriteDataPacketBuffers(packetBuffers []*buf.Buffer) error {
	if len(packetBuffers) == 0 {
		return nil
	}
	session := c.readySession()
	if session == nil {
		buf.ReleaseMulti(packetBuffers)
		return ErrDataChannelNotReady
	}
	return session.EnqueueDataPacketBuffers(packetBuffers)
}

func (c *Client) DroppedOutgoingDataPackets() uint64 {
	return c.droppedOutgoingDataPackets.Load()
}

func (c *Client) TunnelConfiguration() TunnelConfiguration {
	return c.tunnel.configurationSnapshot()
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.lifecycleAccess.Lock()
		c.closed = true
		c.tunnel.close()
		if c.supervisorCancel != nil {
			c.supervisorCancel()
		}
		session := c.currentSession
		supervisorDone := c.supervisorDone
		c.signalStateChangedLocked()
		c.lifecycleAccess.Unlock()
		if session != nil {
			c.closeErr = E.Errors(c.closeErr, session.Close())
		}
		if supervisorDone != nil {
			<-supervisorDone
		}
		c.httpTransport.CloseIdleConnections()
	})
	return c.closeErr
}
