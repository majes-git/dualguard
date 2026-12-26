package client

import "strings"

// tableRoute is a line in the output of netstat -nr on macOS.
type tableRoute struct{ destination, gateway, flags, device string }

func parseRoutes(table string) []tableRoute {
	var routes []tableRoute
	for _, line := range strings.Split(table, "\n") {
		if f := strings.Fields(line); len(f) >= 4 {
			routes = append(routes, tableRoute{f[0], f[1], f[2], f[3]})
		}
	}
	return routes
}

// defaultRoute returns the default route outside of tunnels as arguments for
// route(8). While another VPN has the primary default route, the one of the
// network only applies to sockets bound to its interface (flag I).
func defaultRoute(table []tableRoute) []string {
	var scoped []string
	for _, r := range table {
		if r.destination != "default" || strings.HasPrefix(r.device, "utun") {
			continue
		}
		via := []string{"-gateway", r.gateway}
		if strings.HasPrefix(r.gateway, "link#") {
			via = []string{"-interface", r.device}
		}
		if !strings.Contains(r.flags, "I") {
			return via
		}
		if scoped == nil {
			scoped = via
		}
	}
	return scoped
}

// hasHostRoute looks for a static route to a host over a gateway or device, or
// over any gateway if via is empty.
func hasHostRoute(table []tableRoute, host, via string) bool {
	for _, r := range table {
		if r.destination == host && strings.Contains(r.flags, "S") &&
			(r.gateway == via || r.device == via || via == "" && strings.Contains(r.flags, "G")) {
			return true
		}
	}
	return false
}
