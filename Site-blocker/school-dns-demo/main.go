// Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
// License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
// Attribution required in modified versions: see NOTICE

package main

import (
	_ "school-dns-demo/plugin/schoolfilter"

	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/coremain"

	// Only the CoreDNS plugins the Corefile uses, acl for issue #5 and log for debugging (see the Corefile).
	// core/plugin would compile all of them (cloud DNS providers, Kubernetes, etcd, ...):
	// 4x the build time and memory. A new directive in the Corefile needs its import here.
	_ "github.com/coredns/coredns/plugin/acl"
	_ "github.com/coredns/coredns/plugin/errors"
	_ "github.com/coredns/coredns/plugin/forward"
	_ "github.com/coredns/coredns/plugin/log"
)

func main() {
	directives := make([]string, 0, len(dnsserver.Directives)+1)
	for _, directive := range dnsserver.Directives {
		if directive == "cache" {
			directives = append(directives, "schoolfilter")
		}
		directives = append(directives, directive)
	}
	if err := dnsserver.SetDirectives(directives); err != nil {
		panic(err)
	}
	coremain.Run()
}
