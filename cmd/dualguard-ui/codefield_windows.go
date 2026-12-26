package main

import (
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
)

// codeField shows a box for each of the six digits. A code can be pasted into
// any of them.
type codeField struct {
	boxes    [6]*walk.LineEdit
	onChange func()
	filling  bool // the boxes change by program, not by the user
}

func (f *codeField) widget() Widget {
	var boxes []Widget
	for i := range f.boxes {
		if i == 3 {
			boxes = append(boxes, HSpacer{Size: 8})
		}
		boxes = append(boxes, LineEdit{
			AssignTo: &f.boxes[i], TextAlignment: AlignCenter,
			Font: Font{Family: "Segoe UI", PointSize: 18}, MinSize: Size{Width: 40}, MaxSize: Size{Width: 40},
			Accessibility: Accessibility{Name: tr("Digit ", "Ziffer ") + string(rune('1'+i))},
			OnTextChanged: func() { f.changed(i) },
			OnKeyDown:     func(key walk.Key) { f.keyDown(i, key) },
			OnMouseUp:     func(_, _ int, _ walk.MouseButton) { f.boxes[i].SetTextSelection(0, -1) },
		})
	}
	return Composite{Layout: HBox{MarginsZero: true, Spacing: 6}, Children: append(append([]Widget{HSpacer{}}, boxes...), HSpacer{})}
}

func (f *codeField) code() string {
	var code string
	for _, box := range f.boxes {
		code += box.Text()
	}
	return code
}

// focus selects the digit, so that typing replaces it.
func (f *codeField) focus(i int) {
	i = min(max(i, 0), len(f.boxes)-1)
	f.boxes[i].SetFocus()
	f.boxes[i].SetTextSelection(0, -1)
}

// changed distributes what was typed or pasted into box i.
func (f *codeField) changed(i int) {
	if f.filling {
		return
	}
	f.filling = true
	defer func() { f.filling = false }()
	text := digits(f.boxes[i].Text())
	if len(text) >= len(f.boxes) {
		i = 0 // a whole code
	}
	if text == "" {
		f.boxes[i].SetText("")
	}
	for ; text != "" && i < len(f.boxes); i++ {
		f.boxes[i].SetText(text[:1])
		text = text[1:]
		f.focus(i + 1)
	}
	f.onChange()
}

func (f *codeField) keyDown(i int, key walk.Key) {
	switch key {
	case walk.KeyBack:
		if i > 0 && f.boxes[i].Text() == "" {
			f.focus(i - 1)
			f.boxes[i-1].SetText("")
		}
	case walk.KeyLeft:
		f.focus(i - 1)
	case walk.KeyRight:
		f.focus(i + 1)
	}
}

func digits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, s)
}
