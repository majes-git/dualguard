package client

import (
	"context"
	"log"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// keepMetric sets the metric of the tunnel. The code of the official client
// chooses its own one whenever Windows adds IPv4 or IPv6 to the interface, which
// may be later than the start of the tunnel.
func keepMetric(ctx context.Context, metric uint32) {
	last := ""
	for {
		if err := setMetric(metric); err != nil && err.Error() != last {
			last = err.Error()
			log.Printf("setting the metric: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func setMetric(metric uint32) error {
	adapter, err := driver.OpenAdapter(tunnelName)
	if err != nil {
		return err
	}
	defer adapter.Close()
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		row, err := adapter.LUID().IPInterface(family)
		if err == windows.ERROR_NOT_FOUND {
			continue // this family is turned off, or not there yet
		} else if err != nil {
			return err
		}
		if !row.UseAutomaticMetric && row.Metric == metric {
			continue
		}
		row.UseAutomaticMetric, row.Metric = false, metric
		if err := row.Set(); err != nil {
			return err
		}
		log.Printf("the metric is %d", metric)
	}
	return nil
}
