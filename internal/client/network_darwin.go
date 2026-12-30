package client

import "os/exec"

func currentNetwork() network {
	routes, _ := exec.Command("netstat", "-nr", "-f", "inet").Output()
	gateway, device := defaultGateway(parseRoutes(string(routes)))
	n := network{Gateway: gateway}
	if gateway == "" {
		return n
	}
	for range 2 {
		neighbor, _ := exec.Command("arp", "-n", "-i", device, gateway).Output()
		if n.MAC = bsdNeighbor(string(neighbor)); n.MAC != "" {
			break
		}
		wakeRouter(gateway)
	}
	return n
}
