package client

import "os"

func currentNetwork() network {
	routes, _ := os.ReadFile("/proc/net/route")
	n := network{Gateway: linuxGateway(string(routes))}
	if n.Gateway == "" {
		return n
	}
	for range 2 {
		neighbors, _ := os.ReadFile("/proc/net/arp")
		if n.MAC = linuxNeighbor(string(neighbors), n.Gateway); n.MAC != "" {
			break
		}
		wakeRouter(n.Gateway)
	}
	return n
}
