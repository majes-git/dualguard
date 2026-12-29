//go:build !linux

package main

import (
	"log"
	"os"
)

// maxLog limits the log file of the service. Together with the file before it,
// the log takes twice as much.
const maxLog = 1 << 20

// logFile starts a new file when the current one is full and keeps only one
// old one. The log package calls Write only once at a time.
type logFile struct {
	path string
	max  int64
	file *os.File
	next int64            // size at which to try it again after a failure
	uses func(f *os.File) // called with every new file, may be nil
}

// logTo sends the log to the file at path.
func logTo(path string, uses func(*os.File)) error {
	l := &logFile{path: path, max: maxLog, uses: uses}
	if err := l.open(); err != nil {
		return err
	}
	log.SetOutput(l)
	return nil
}

func (l *logFile) open() error {
	// Only for administrators, as it has the output of commands.
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	l.file = f
	if l.uses != nil {
		l.uses(f)
	}
	return nil
}

func (l *logFile) Write(p []byte) (int, error) {
	if l.file == nil {
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	if info, err := l.file.Stat(); err == nil && info.Size() > 0 {
		if size := info.Size() + int64(len(p)); size > max(l.max, l.next) {
			l.file.Close() // Windows does not rename open files
			l.file = nil
			l.next = 0
			if os.Rename(l.path, l.path+".old") != nil {
				l.next = size + l.max/16 // somebody has it open
			}
			if err := l.open(); err != nil {
				return 0, err
			}
		}
	}
	return l.file.Write(p)
}
