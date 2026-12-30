package client

import (
	"context"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// keepMetric sets the metric of the tunnel, unless it is automatic, and logs
// the one that Windows uses. The code of the official client chooses its own
// one whenever Windows adds IPv4 or IPv6 to the interface, which may be later
// than the start of the tunnel.
func keepMetric(ctx context.Context, c *tunnelConfig) {
	last, before, logged := "", "", ""
	for {
		pause := time.Second
		metric, err := setMetric(uint32(c.Metric))
		if err != nil && err.Error() != last && ctx.Err() == nil {
			last = err.Error()
			c.steps.warn("setting the metric: %v", err)
		}
		// Windows may still be at work after the first look.
		if err == nil && metric != "" && metric == before {
			if metric != logged && ctx.Err() == nil {
				c.reportMetric(metric)
				logged = metric
			}
			if c.Metric == 0 {
				pause = 10 * time.Second
			}
		}
		before = metric
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

// setMetric returns the metric that is in use. It only changes it if metric is
// not 0.
func setMetric(metric uint32) (string, error) {
	adapter, err := driver.OpenAdapter(tunnelName)
	if err != nil {
		return "", err
	}
	defer adapter.Close()
	var values []string
	for _, family := range []struct {
		id   winipcfg.AddressFamily
		name string
	}{{windows.AF_INET, "IPv4"}, {windows.AF_INET6, "IPv6"}} {
		row, err := adapter.LUID().IPInterface(family.id)
		if err == windows.ERROR_NOT_FOUND {
			continue // this family is turned off, or not there yet
		} else if err != nil {
			return "", err
		}
		if metric != 0 && (row.UseAutomaticMetric || row.Metric != metric) {
			row.UseAutomaticMetric, row.Metric = false, metric
			if err := row.Set(); err != nil {
				return "", err
			}
		}
		values = append(values, fmt.Sprintf("%d (%s)", row.Metric, family.name))
	}
	return strings.Join(values, ", "), nil
}
