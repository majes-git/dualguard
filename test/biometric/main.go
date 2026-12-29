// Command biometric plays the app on a Mac with Touch ID for tests: it logs in
// through the client service with a key in a file.
//
//	biometric KEYFILE register CODE   adds the key for the connected profile
//	biometric KEYFILE up NAME         connects
//	biometric KEYFILE reset NAME      removes all keys of the connected profile
//	biometric - log 0                 prints the steps of the connections
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"log"
	"os"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/ipc"
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 4 {
		log.Fatal("usage: biometric KEYFILE register CODE | up NAME | reset NAME | log 0")
	}
	if os.Args[2] == "log" {
		for _, e := range call(&ipc.Request{Command: ipc.CmdLog}).Log {
			fmt.Printf("%s:%s: %s\n", e.Profile, e.Level, e.Text)
		}
		return
	}
	key := load(os.Args[1])
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	check(err)
	switch os.Args[2] {
	case "register":
		call(&ipc.Request{Command: ipc.CmdRegisterBiometric, Code: os.Args[3], KeyKind: biometric.TouchID, Key: public, Device: "Test Mac"})
	case "up":
		signature := sign(key, call(&ipc.Request{Command: ipc.CmdBiometric, Name: os.Args[3], Key: public}).Message)
		fmt.Println(call(&ipc.Request{Command: ipc.CmdConnect, Name: os.Args[3], Signature: signature}).Status.State)
	case "reset":
		resp := call(&ipc.Request{Command: ipc.CmdStartReset, Key: public})
		if resp.Status.Active != os.Args[3] {
			log.Fatalf("the active profile is %q", resp.Status.Active)
		}
		before := resp.Status.Keys
		after := call(&ipc.Request{Command: ipc.CmdReset, Signature: sign(key, resp.Message)}).Status.Keys
		fmt.Printf("keys before %q, after %q\n", before, after)
	}
}

func sign(key *ecdsa.PrivateKey, message []byte) []byte {
	hash := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	check(err)
	return signature
}

func load(file string) *ecdsa.PrivateKey {
	if data, err := os.ReadFile(file); err == nil {
		key, err := x509.ParseECPrivateKey(data)
		check(err)
		return key
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	data, err := x509.MarshalECPrivateKey(key)
	check(err)
	check(os.WriteFile(file, data, 0o600))
	return key
}

func call(req *ipc.Request) *ipc.Response {
	resp, err := ipc.Exchange(req)
	check(err)
	if resp.Error != nil {
		log.Fatalf("%s: %s", resp.Error.Code, resp.Error.Message)
	}
	return resp
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
