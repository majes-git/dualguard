package mobile

import (
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

func openTUN(fd int) (tun.Device, error) {
	d, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		unix.Close(fd)
	}
	return d, err
}
