// A gRPC lab target: POST /shop.Orders/Find takes a message with field 1
// (customer, string) and field 2 (note, string). Field 1 is pasted into a
// "SQL" string literal: an odd number of quotes fails with SQLite's error,
// sent as a trailers-only gRPC error. Field 2 is handled safely.
package main

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
)

func fields(b []byte) map[int]string {
	out := map[int]string{}
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 {
			return out
		}
		b = b[n:]
		num, wt := int(key>>3), key&7
		switch wt {
		case 0:
			_, n = binary.Uvarint(b)
			if n <= 0 {
				return out
			}
			b = b[n:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || int(l) > len(b[n:]) {
				return out
			}
			out[num] = string(b[n : n+int(l)])
			b = b[n+int(l):]
		default:
			return out
		}
	}
	return out
}

func reply(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	p := append([]byte{0x0a, byte(len(msg))}, msg...)
	frame := make([]byte, 5)
	binary.BigEndian.PutUint32(frame[1:], uint32(len(p)))
	w.WriteHeader(200)
	w.Write(append(frame, p...))
	w.Header().Set("Grpc-Status", "0")
	w.Header().Set("Grpc-Message", "")
}

func fail(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Grpc-Status", "13")
	w.Header().Set("Grpc-Message", strings.ReplaceAll(url.PathEscape(msg), "%3A", ":"))
	w.WriteHeader(200)
}

func main() {
	http.HandleFunc("/shop.Orders/Find", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if len(body) < 5 || body[0] != 0 {
			fail(w, "bad frame")
			return
		}
		f := fields(body[5:])
		if strings.Count(f[1], "'")%2 == 1 {
			fail(w, fmt.Sprintf("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '%s' at line 1", f[1][strings.LastIndex(f[1], "'"):]))
			return
		}
		reply(w, "orders for "+f[1]+" ("+f[2]+")")
	})
	srv := &http.Server{Addr: "127.0.0.1:3443", TLSConfig: &tls.Config{NextProtos: []string{"h2"}}}
	log.Fatal(srv.ListenAndServeTLS("cert.pem", "key.pem"))
}
