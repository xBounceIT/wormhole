// Serves a self-signed appliance page until the browser test closes stdin.
package main

import (
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
)

func main() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/console/socket" {
			fixtureUpgrade(w, r)
			return
		}
		if r.URL.Path == "/dashboard-icon.svg" {
			// Require the page's authenticated request even if Chromium has cached TLS trust.
			cookie, err := r.Cookie("fixture")
			if err != nil || cookie.Value != "console-session" || r.Header.Get("Sec-Fetch-Mode") != "same-origin" {
				http.Error(w, "Missing document session", http.StatusForbidden)
				return
			}
		}
		if r.URL.Path == "/brand.svg" || r.URL.Path == "/dashboard-icon.svg" {
			w.Header().Set("Content-Type", "image/svg+xml")
			fmt.Fprint(w, `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><rect width="16" height="16" fill="green"/></svg>`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/console" {
			fmt.Fprint(w, "<title>Console connecting</title><script>const socket = new WebSocket('wss://' + location.host + '/console/socket'); socket.onmessage = ({ data }) => { document.title = data; }; socket.onerror = () => { document.title = 'Console upgrade failed'; };</script>")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "fixture", Value: "console-session", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/"})
		fmt.Fprint(w, `<title>HTTPS appliance</title><link rel="icon" href="/dashboard-icon.svg"><img id="brand" src="/brand.svg" alt="Demo brand">`)
	}))
	defer server.Close()
	fmt.Println(server.URL)
	io.Copy(io.Discard, os.Stdin)
}

// A small RFC 6455 server for the synthetic console: cookies stay same-origin and the
// upgrade emits a text message that the browser must receive through the same route.
func fixtureUpgrade(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("fixture")
	key := r.Header.Get("Sec-WebSocket-Key")
	if err != nil || cookie.Value != "console-session" || key == "" || r.Header.Get("Origin") != "https://"+r.Host {
		http.Error(w, "Missing console session or handshake", http.StatusUnauthorized)
		return
	}
	conn, stream, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	// RFC 6455 requires SHA-1 here; it is a handshake checksum, not authentication.
	accept := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	fmt.Fprintf(stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(accept[:]))
	message := "Console connected"
	stream.Write([]byte{0x81, byte(len(message))})
	fmt.Fprint(stream, message)
	stream.Flush()
}
