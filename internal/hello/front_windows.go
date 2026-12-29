package hello

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32                 = windows.NewLazySystemDLL("user32.dll")
	procFindWindow         = user32.NewProc("FindWindowW")
	procSetForeground      = user32.NewProc("SetForegroundWindow")
	procAllowSetForeground = user32.NewProc("AllowSetForegroundWindow")
	dialogClass            = windows.StringToUTF16Ptr("Credential Dialog Xaml Host")
)

// bringToFront puts the question of Windows in front of the other windows as
// soon as it appears, until stop is called. After that it leaves it alone.
// Behind another window, Windows recognizes the face and refuses it anyway.
func bringToFront() (stop func()) {
	const anyProcess = 0xffffffff
	procAllowSetForeground.Call(anyProcess)
	end, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			if dialog, _, _ := procFindWindow.Call(uintptr(unsafe.Pointer(dialogClass)), 0); dialog != 0 {
				if uintptr(windows.GetForegroundWindow()) == dialog {
					return
				}
				procSetForeground.Call(dialog)
			}
			select {
			case <-end:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	return func() { close(end); <-ended }
}
