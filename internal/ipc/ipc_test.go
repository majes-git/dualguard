package ipc

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

type pipeListener chan net.Conn

func (l pipeListener) Accept() (net.Conn, error) {
	if c, ok := <-l; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l pipeListener) Close() error   { close(l); return nil }
func (l pipeListener) Addr() net.Addr { return nil }

// Like a pipe on Windows, net.Pipe has no buffer.
func TestServeWithoutBuffer(t *testing.T) {
	l := make(pipeListener)
	defer l.Close()
	go Serve(l, func(req *Request) *Response { return &Response{Name: req.Name} })
	for n := range 1100 {
		client, server := net.Pipe()
		l <- server
		client.SetDeadline(time.Now().Add(2 * time.Second))
		name := strings.Repeat("x", n)
		if err := json.NewEncoder(client).Encode(&Request{Command: CmdStatus, Name: name}); err != nil {
			t.Fatalf("a request with a name of %d bytes: %v", n, err)
		}
		var resp Response
		if err := newDecoder(client).Decode(&resp); err != nil || resp.Name != name {
			t.Fatalf("a response with a name of %d bytes: %v", n, err)
		}
		client.Close()
	}
}
