package easyconnect

import (
	"context"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/stretchr/testify/require"
)

func TestReconnectStateBacksOffToMaximum(t *testing.T) {
	t.Parallel()
	reconnect := newReconnectState()
	require.Equal(t, clientReconnectInitialBackoff, reconnect.backoff)
	reconnect.attemptFailed()
	require.Equal(t, 2*clientReconnectInitialBackoff, reconnect.backoff)
	for range 10 {
		reconnect.attemptFailed()
	}
	require.Equal(t, clientReconnectMaximumBackoff, reconnect.backoff)
}

func TestReconnectStateTunnelLostStartsReconnectBudget(t *testing.T) {
	t.Parallel()
	reconnect := newReconnectState()
	reconnect.attemptFailed()
	reconnect.tunnelLost(time.Minute)
	require.True(t, reconnect.established)
	require.True(t, reconnect.reconnecting)
	require.Equal(t, time.Minute, reconnect.timeoutRemaining)
	require.Equal(t, clientReconnectInitialBackoff, reconnect.backoff)
}

func TestWaitClientReconnectBackoffSpendsReconnectBudget(t *testing.T) {
	t.Parallel()
	client := &Client{stateChanged: make(chan struct{})}
	reconnect := newReconnectState()
	reconnect.tunnelLost(3 * time.Millisecond)
	reconnect.backoff = time.Millisecond
	require.True(t, client.waitClientReconnectBackoff(t.Context(), &reconnect))
	require.Equal(t, 2*time.Millisecond, reconnect.timeoutRemaining)
	require.NoError(t, client.terminalError)
}

func TestWaitClientReconnectBackoffFailsOnExhaustedBudget(t *testing.T) {
	t.Parallel()
	client := &Client{stateChanged: make(chan struct{})}
	reconnect := newReconnectState()
	reconnect.tunnelLost(0)
	require.False(t, client.waitClientReconnectBackoff(t.Context(), &reconnect))
	require.ErrorIs(t, client.terminalError, ErrReconnectTimeout)
}

func TestWaitClientReconnectBackoffStopsWithContext(t *testing.T) {
	t.Parallel()
	client := &Client{stateChanged: make(chan struct{})}
	reconnect := newReconnectState()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.False(t, client.waitClientReconnectBackoff(ctx, &reconnect))
}

func TestTunnelPublisherDispatchesInOrderAndFailsOnCallbackError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		callbackErr := E.New("apply failed")
		var reasons []TunnelEventReason
		publisher := newTunnelPublisher(func(event TunnelEvent) error {
			reasons = append(reasons, event.Reason)
			if event.Reason == TunnelEventReestablishment {
				return callbackErr
			}
			return nil
		})
		var failedErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			publisher.dispatch(func(err error) {
				failedErr = err
			})
		}()

		publisher.publish(TunnelEventInitial, TunnelConfiguration{MTU: 1400})
		publisher.publish(TunnelEventReestablishment, TunnelConfiguration{MTU: 1300})
		publisher.publish(TunnelEventDisconnect, TunnelConfiguration{})
		<-done

		require.Equal(t, []TunnelEventReason{TunnelEventInitial, TunnelEventReestablishment}, reasons)
		require.ErrorIs(t, failedErr, errTunnelEvent)
		require.ErrorIs(t, failedErr, callbackErr)
	})
}

func TestSuspendAndResumeWakeWaitResumed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		client := &Client{
			httpTransport: &http.Transport{},
			stateChanged:  make(chan struct{}),
		}
		require.False(t, client.isSuspended())
		client.Suspend()
		require.True(t, client.isSuspended())

		resumed := make(chan bool, 1)
		go func() {
			resumed <- client.waitResumed(t.Context())
		}()
		synctest.Wait()
		require.Empty(t, resumed)

		client.Resume()
		require.False(t, client.isSuspended())
		require.True(t, <-resumed)
	})
}

func TestReadDataPacketsBatchesSessionIncomingAndDrainReleasesRemainder(t *testing.T) {
	t.Parallel()
	session := &tunnelSession{
		incoming: make(chan *buf.Buffer, 4),
	}
	session.incoming <- newPacketBufferFrom([]byte{1})
	session.incoming <- newPacketBufferFrom([]byte{2})
	session.incoming <- newPacketBufferFrom([]byte{3})

	client := &Client{
		stateChanged:     make(chan struct{}),
		currentSession:   session,
		publishedSession: session,
	}
	packets, err := client.ReadDataPackets(t.Context())
	require.NoError(t, err)
	require.Len(t, packets, 3)
	require.Equal(t, []byte{1}, packets[0].Bytes())
	require.Equal(t, []byte{2}, packets[1].Bytes())
	require.Equal(t, []byte{3}, packets[2].Bytes())
	buf.ReleaseMulti(packets)

	session.incoming <- newPacketBufferFrom([]byte{4})
	session.drainIncoming()
	require.Empty(t, session.incoming)
}
