package client

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	pathpkg "path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/majes-git/dualguard/internal/aeszip"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/ipc"
)

const (
	exportTime  = 2 * time.Minute // from the permission to the export
	profileSize = 64 << 10
	archiveSize = 90 << 10 // base64 has to fit into a message of package ipc
)

var errNotAllowed = &ipc.Error{Code: ipc.ErrNotAllowed, Message: "an administrator has to allow the export"}

// exportPermission is for one export. The user interface runs without special
// rights, so it lets an administrator pass the hash of its ticket to the service.
type exportPermission struct {
	hash  [sha256.Size]byte
	until time.Time
}

func (m *Manager) allowExport(req *ipc.Request) error {
	if !req.Elevated {
		return errNotAllowed
	}
	if len(req.Key) != sha256.Size {
		return errors.New("invalid ticket")
	}
	m.set(func() { m.export = exportPermission{[sha256.Size]byte(req.Key), time.Now().Add(exportTime)} })
	return nil
}

// exportProfiles returns all profiles with their keys in an encrypted archive.
func (m *Manager) exportProfiles(req *ipc.Request) ([]byte, error) {
	if utf8.RuneCountInString(req.Password) < ipc.MinPassword {
		return nil, fmt.Errorf("the password needs at least %d characters", ipc.MinPassword)
	}
	allowed := false
	m.set(func() {
		if allowed = sha256.Sum256(req.Key) == m.export.hash && time.Now().Before(m.export.until); allowed {
			m.export = exportPermission{}
		}
	})
	if !allowed {
		return nil, errNotAllowed
	}
	var files []aeszip.File
	for _, name := range m.profiles() {
		p, err := m.load(name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		file := aeszip.File{Name: name + profileExt, Data: p.Format()}
		if p.WireGuard != nil { // its name is the one of the file, as in other apps
			p.Name = ""
			file = aeszip.File{Name: name + ".conf", Data: p.Format()}
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		return nil, errors.New("there are no profiles")
	}
	var b bytes.Buffer
	if err := aeszip.Write(&b, req.Password, files); err != nil {
		return nil, err
	}
	if b.Len() > archiveSize {
		return nil, errors.New("there are too many profiles for one file")
	}
	m.steps("").info("the profiles were exported")
	return b.Bytes(), nil
}

// importArchive adds the profiles from an export, also from one of the WireGuard
// apps. It adds all of them or none. Those that exist already are left out.
func (m *Manager) importArchive(req *ipc.Request) (names, ignored []string, skipped int, err error) {
	if req.Password == "" {
		if needed, err := aeszip.NeedsPassword(req.Archive); err != nil {
			return nil, nil, 0, err
		} else if needed {
			return nil, nil, 0, &ipc.Error{Code: ipc.ErrPassword, Message: "the ZIP file needs a password"}
		}
	}
	files, err := aeszip.Read(req.Archive, req.Password, profileSize, func(name string) bool {
		ext := strings.ToLower(pathpkg.Ext(name))
		return (ext == profileExt || ext == ".conf") && !strings.HasPrefix(pathpkg.Base(name), ".")
	})
	if errors.Is(err, aeszip.ErrPassword) {
		return nil, nil, 0, &ipc.Error{Code: ipc.ErrPassword, Message: err.Error()}
	} else if err != nil {
		return nil, nil, 0, err
	}
	if len(files) == 0 {
		return nil, nil, 0, errors.New("the ZIP file has no profiles")
	}
	m.op.Lock()
	defer m.op.Unlock()
	var profiles []*conf.Profile
	taken := map[string]bool{}
	for _, f := range files {
		p, without, err := conf.ParseImported(f.Data)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("%s: %w", f.Name, err)
		}
		if p.Name == "" {
			p.Name = conf.NameFromFile(f.Name)
		}
		if m.hasSame(p) {
			skipped++
			continue
		}
		first := p.Name[:min(len(p.Name), 44)] // leaves space for a number
		for i := 2; m.exists(p.Name) || taken[strings.ToLower(p.Name)]; i++ {
			p.Name = fmt.Sprintf("%s-%d", first, i)
		}
		taken[strings.ToLower(p.Name)] = true
		profiles = append(profiles, p)
		for _, setting := range without {
			ignored = append(ignored, p.Name+": "+setting)
		}
	}
	for i, p := range profiles {
		if err := m.add(p); err != nil {
			for _, name := range names[:i] {
				m.removeFile(name)
			}
			return nil, nil, 0, err
		}
		names = append(names, p.Name)
	}
	return names, ignored, skipped, nil
}

// hasSame reports whether a profile with this name and content exists.
func (m *Manager) hasSame(p *conf.Profile) bool {
	old, err := m.load(p.Name)
	if err != nil {
		return false
	}
	old.Name, old.German = p.Name, p.German
	return bytes.Equal(old.Format(), p.Format())
}
