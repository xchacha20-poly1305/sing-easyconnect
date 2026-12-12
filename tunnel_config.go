package easyconnect

import (
	"net/netip"
	"slices"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

type TunnelEventReason string

const (
	TunnelEventInitial         TunnelEventReason = "initial"
	TunnelEventReestablishment TunnelEventReason = "reestablishment"
	TunnelEventDisconnect      TunnelEventReason = "disconnect"
)

type TunnelConfiguration struct {
	MTU           uint32
	Addresses     []netip.Prefix
	Routes        []TunnelRoute
	DNS           []netip.Addr
	Hosts         []DNSHost
	SearchDomains []string
	Resources     []Resource
}

// DNSHost is one name from rclist <Dns data="id:host:ipv4">. The official
// client serves this table from a local stub; iptunDns is often 0.0.0.0.
type DNSHost struct {
	Domain    string
	Addresses []netip.Addr
}

type TunnelRoute struct {
	Prefix netip.Prefix
}

// TunnelEvent reports that the tunnel came up or went down, in the order the
// two happen. A caller that programs a TUN device from Configuration has to
// hear about the tunnel going down as well: the address the gateway assigned
// belongs to the session that ended, and the next session may be handed a
// different one.
type TunnelEvent struct {
	Reason TunnelEventReason
	// Configuration is zero when Reason is TunnelEventDisconnect.
	Configuration TunnelConfiguration
}

type tunnelPublisher struct {
	access        sync.Mutex
	configuration TunnelConfiguration
	onEvent       func(TunnelEvent) error
	wake          *sync.Cond
	events        []TunnelEvent
	stopped       bool
}

func newTunnelPublisher(onEvent func(TunnelEvent) error) *tunnelPublisher {
	publisher := &tunnelPublisher{onEvent: onEvent}
	publisher.wake = sync.NewCond(&publisher.access)
	return publisher
}

func (p *tunnelPublisher) configurationSnapshot() TunnelConfiguration {
	p.access.Lock()
	defer p.access.Unlock()
	return cloneTunnelConfiguration(p.configuration)
}

func (p *tunnelPublisher) publish(reason TunnelEventReason, configuration TunnelConfiguration) {
	p.access.Lock()
	p.configuration = configuration
	if p.onEvent != nil && !p.stopped {
		p.events = append(p.events, TunnelEvent{
			Reason:        reason,
			Configuration: cloneTunnelConfiguration(configuration),
		})
		p.wake.Signal()
	}
	p.access.Unlock()
}

func (p *tunnelPublisher) dispatch(fail func(error)) {
	for {
		p.access.Lock()
		for len(p.events) == 0 && !p.stopped {
			p.wake.Wait()
		}
		if p.stopped {
			p.events = nil
			p.access.Unlock()
			return
		}
		event := p.events[0]
		p.events[0] = TunnelEvent{}
		p.events = p.events[1:]
		p.access.Unlock()
		if err := p.onEvent(event); err != nil {
			p.close()
			fail(E.Errors(errTunnelEvent, E.Cause(err, "handle easyconnect tunnel event")))
			return
		}
	}
}

func (p *tunnelPublisher) close() {
	p.access.Lock()
	p.stopped = true
	p.events = nil
	p.wake.Signal()
	p.access.Unlock()
}

func cloneTunnelConfiguration(configuration TunnelConfiguration) TunnelConfiguration {
	configuration.Addresses = slices.Clone(configuration.Addresses)
	configuration.Routes = slices.Clone(configuration.Routes)
	configuration.DNS = slices.Clone(configuration.DNS)
	configuration.Hosts = cloneDNSHosts(configuration.Hosts)
	configuration.SearchDomains = slices.Clone(configuration.SearchDomains)
	configuration.Resources = cloneResources(configuration.Resources)
	return configuration
}

func cloneDNSHosts(hosts []DNSHost) []DNSHost {
	hosts = slices.Clone(hosts)
	for i := range hosts {
		hosts[i].Addresses = slices.Clone(hosts[i].Addresses)
	}
	return hosts
}

func buildTunnelConfiguration(
	parameters tunnelParameters,
	resources []Resource,
	hosts []DNSHost,
	assignedAddress netip.Addr,
	mtu uint32,
) TunnelConfiguration {
	configuration := TunnelConfiguration{
		MTU:       mtu,
		DNS:       slices.Clone(parameters.dns),
		Hosts:     cloneDNSHosts(hosts),
		Resources: resources,
	}
	if assignedAddress.IsValid() {
		configuration.Addresses = []netip.Prefix{netip.PrefixFrom(assignedAddress, assignedAddress.BitLen())}
	}
	routes := make([]netip.Prefix, 0, len(resources))
	for _, resource := range resources {
		routes = append(routes, resource.Prefixes()...)
		configuration.SearchDomains = append(configuration.SearchDomains, resource.Domains()...)
	}
	for _, host := range hosts {
		configuration.SearchDomains = append(configuration.SearchDomains, host.Domain)
		for _, address := range host.Addresses {
			routes = append(routes, netip.PrefixFrom(address, address.BitLen()))
		}
	}
	for _, address := range parameters.dns {
		routes = append(routes, netip.PrefixFrom(address, address.BitLen()))
	}
	for _, prefix := range mergePrefixes(routes) {
		configuration.Routes = append(configuration.Routes, TunnelRoute{Prefix: prefix})
	}
	configuration.SearchDomains = sortedUnique(configuration.SearchDomains)
	return configuration
}

func mergePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	prefixes = slices.Clone(prefixes)
	slices.SortFunc(prefixes, func(a netip.Prefix, b netip.Prefix) int {
		if compared := a.Addr().Compare(b.Addr()); compared != 0 {
			return compared
		}
		return a.Bits() - b.Bits()
	})
	merged := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		prefix = prefix.Masked()
		if len(merged) > 0 && merged[len(merged)-1].Overlaps(prefix) && merged[len(merged)-1].Bits() <= prefix.Bits() {
			continue
		}
		merged = append(merged, prefix)
	}
	return merged
}

func sortedUnique(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	values = slices.Clone(values)
	slices.Sort(values)
	return slices.Compact(values)
}
