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
	"strings"
	"time"
)

func main() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/downloads/") {
			serveDownloads(w, r)
			return
		}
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

// Both profiles visit the same HTTPS origin. Only the HttpOnly cookie identifies
// the account in a subsequent download, including a redirect and failed transfer.
func serveDownloads(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	name := strings.TrimPrefix(r.URL.Path, "/downloads/")
	if name == "one" || name == "two" {
		http.SetCookie(w, &http.Cookie{Name: "account", Value: name, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/downloads/"})
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<title>Downloads</title>
			<a id="attachment" href="redirect">Backup</a>
			<a id="link" href="bytes.bin">Binary</a>
			<a id="blob" download="generated.txt">Generated</a>
			<a id="data" download="inline.txt" href="data:text/plain,inline">Data</a>
			<a id="slow" href="slow">Slow</a>
			<a id="stream" href="stream">Stream</a>
			<a id="error" href="error">Error</a>
			<script>document.getElementById('blob').href = URL.createObjectURL(new Blob(['generated'], {type: 'text/plain'}))</script>`)
		return
	}
	account, err := r.Cookie("account")
	if err != nil || (account.Value != "one" && account.Value != "two") {
		http.Error(w, "No session", http.StatusUnauthorized)
		return
	}
	if name == "redirect" {
		http.Redirect(w, r, "/downloads/config", http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	if name != "bytes.bin" {
		w.Header().Set("Content-Disposition", `attachment; filename="backup.bin"`)
	}
	if name == "slow" || name == "stream" || name == "error" {
		w.Header().Set("Content-Length", "1048576")
		// Keep the response moving after Chromium opens the picker. An initial
		// buffered chunk alone may leave getReceivedBytes() at zero.
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		chunk := make([]byte, 65536)
		for i := byte(0); i < 16; i++ {
			chunk[0] = i
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			if name == "error" {
				return
			}
			if name == "slow" && i == 14 {
				<-r.Context().Done()
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
			}
		}
		return
	}
	fmt.Fprint(w, account.Value, "\x00\xff")
}
