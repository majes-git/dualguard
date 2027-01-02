// A security key for NFC in software, for test/android.sh. Commands come as hex digits
// over TCP, one in a line, and the answers go back in the same way. Each connection is a
// tap with the same key. Its PIN is 123456. Usage: androidkey ADDRESS
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/majes-git/dualguard/internal/fido"
)

func main() {
	l, err := net.Listen("tcp", os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
	card := fido.NewVirtualCard()
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		for lines := bufio.NewScanner(c); lines.Scan(); {
			command, err := hex.DecodeString(lines.Text())
			if err != nil {
				log.Print(err)
				break
			}
			answer, err := card.Transceive(command)
			if err != nil {
				log.Print(err)
				break
			}
			fmt.Fprintf(c, "%x\n", answer)
		}
		c.Close()
	}
}
