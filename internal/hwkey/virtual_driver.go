package hwkey

// AddVirtual plugs a Virtual into this process, for tests of other packages.
func AddVirtual(v *Virtual) { drivers = append(drivers, virtualDriver{v}) }

type virtualDriver struct{ v *Virtual }

func (d virtualDriver) Kind() string { return "virtual" }

func (d virtualDriver) List() ([]Device, error) {
	p, err := openPIV(d.v)
	if err != nil {
		return nil, err
	}
	_, err = p.Key()
	return []Device{{Kind: d.Kind(), Name: "Virtual YubiKey", Serial: p.serial(), Ready: err == nil}}, nil
}

func (d virtualDriver) Open(string) (Token, error) { return openPIV(d.v) }
