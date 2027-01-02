//go:build !linux

package mobile

import (
	"errors"

	"golang.zx2c4.com/wireguard/tun"
)

func openTUN(int) (tun.Device, error) {
	return nil, errors.New("not possible on this system yet")
}
