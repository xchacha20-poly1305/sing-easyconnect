package easyconnect

import (
	"testing"
	"testing/synctest"

	"github.com/stretchr/testify/require"
)

func TestDataPacketQueueWraps(t *testing.T) {
	t.Parallel()
	queue := newDataPacketQueue[int](2)
	require.Equal(t, 2, queue.TryPushBatch([]int{1, 2, 99}))
	require.Equal(t, []int{1}, queue.Pop(1))
	require.Equal(t, 1, queue.TryPushBatch([]int{3, 100}))
	require.Equal(t, []int{2, 3}, queue.Pop(0))
}

func TestDataPacketQueueDrain(t *testing.T) {
	t.Parallel()
	queue := newDataPacketQueue[int](4)
	require.Equal(t, 3, queue.TryPushBatch([]int{1, 2, 3}))
	var drained []int
	queue.Drain(func(item int) {
		drained = append(drained, item)
	})
	require.Equal(t, []int{1, 2, 3}, drained)
	require.Empty(t, queue.Pop(0))
}

func TestDataPacketQueueCloseStopsPushesAndWakes(t *testing.T) {
	t.Parallel()
	queue := newDataPacketQueue[int](2)
	wake := queue.Wake()
	select {
	case <-wake:
		t.Fatal("empty queue must not be ready")
	default:
	}

	queue.Close()
	require.True(t, queue.Closed())
	require.Zero(t, queue.TryPushBatch([]int{1}))
	select {
	case <-wake:
	default:
		t.Fatal("closing the queue must wake waiters")
	}
}

func TestDataPacketQueueWake(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		queue := newDataPacketQueue[int](1)
		select {
		case <-queue.Wake():
			t.Fatal("empty queue must not be ready")
		default:
		}

		go func() {
			queue.TryPushBatch([]int{7})
		}()
		synctest.Wait()
		select {
		case <-queue.Wake():
		default:
			t.Fatal("queue must wake after a push")
		}
		require.Equal(t, []int{7}, queue.Pop(1))
	})
}

func TestDataPacketQueuePopIntoReusesTheBatch(t *testing.T) {
	t.Parallel()
	queue := newDataPacketQueue[int](4)
	require.Equal(t, 2, queue.TryPushBatch([]int{1, 2}))
	batch := queue.PopInto(nil, 0)
	require.Equal(t, []int{1, 2}, batch)
	backing := &batch[0]

	require.Equal(t, 2, queue.TryPushBatch([]int{3, 4}))
	batch = queue.PopInto(batch, 0)
	require.Equal(t, []int{3, 4}, batch)
	require.Same(t, backing, &batch[0])

	// An empty queue empties the batch rather than replacing it.
	batch = queue.PopInto(batch, 0)
	require.Empty(t, batch)
	require.Equal(t, 2, cap(batch))
}
