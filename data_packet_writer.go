package easyconnect

import (
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

func (s *tunnelSession) EnqueueDataPacketBuffers(packetBuffers []*buf.Buffer) error {
	pushed := s.outgoing.TryPushBatch(packetBuffers)
	if pushed == len(packetBuffers) {
		return nil
	}
	s.dropOutboundDataPackets(packetBuffers[pushed:])
	if s.outgoing.Closed() {
		return ErrDataChannelNotReady
	}
	return nil
}

func (s *tunnelSession) enqueueDataChannelProbe(packetBuffer *buf.Buffer) error {
	packetBuffers := [1]*buf.Buffer{packetBuffer}
	if s.outgoing.TryPushBatch(packetBuffers[:]) == 1 {
		return nil
	}
	packetBuffer.Release()
	if s.outgoing.Closed() {
		return ErrDataChannelNotReady
	}
	// A full queue means outbound traffic is already queued for the upload
	// channel; dropping the probe avoids inflating droppedOutgoing and keeps
	// the keepalive goroutine from blocking on a stalled upload write.
	return nil
}

func (s *tunnelSession) runOutgoingDataPacketWriter() {
	defer s.outgoing.Drain((*buf.Buffer).Release)
	var packetBuffers []*buf.Buffer
	for {
		packetBuffers = s.outgoing.PopInto(packetBuffers, 0)
		if len(packetBuffers) == 0 {
			if s.outgoing.Closed() {
				return
			}
			<-s.outgoing.Wake()
			continue
		}
		if s.outgoing.Closed() {
			s.dropOutboundDataPackets(packetBuffers)
			continue
		}
		// The session releases the buffers and fails itself on a write error,
		// which the supervisor turns into a reconnection.
		err := s.writeDataPacketBuffers(packetBuffers)
		if err != nil {
			s.logger.Debug(E.Cause(err, "write outbound data packets"))
		}
	}
}

func (s *tunnelSession) dropOutboundDataPackets(packetBuffers []*buf.Buffer) {
	buf.ReleaseMulti(packetBuffers)
	if s.droppedOutgoing != nil {
		s.droppedOutgoing.Add(uint64(len(packetBuffers)))
	}
}
