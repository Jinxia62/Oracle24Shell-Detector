package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func loopbackTNS(t *testing.T, serve func(net.Conn) error) (string, int, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		done <- serve(conn)
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, done
}

func readFixtureConnect(conn net.Conn) error {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[:2]))
	if n < 8 {
		return fmt.Errorf("bad fixture CONNECT length")
	}
	_, err := io.ReadFull(conn, make([]byte, n-8))
	return err
}

func fixtureHandshake(conn net.Conn, version [4]byte) error {
	if err := readFixtureConnect(conn); err != nil {
		return err
	}
	if _, err := conn.Write([]byte{0, 8, 0, 0, 2, 0, 0, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(conn, make([]byte, 150)); err != nil {
		return err
	}
	na := []byte{0, 0, 0xde, 0xad, 0xbe, 0xef, 0, 4, 0, 5, version[0], version[1], version[2], version[3]}
	hdr := make([]byte, 8)
	binary.BigEndian.PutUint32(hdr, uint32(len(na)+8))
	hdr[4] = 6
	_, err := conn.Write(append(hdr, na...))
	return err
}

func fixtureHTTP(conn net.Conn, response string) error {
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint32(hdr[:4]))
	if n < 10 || n > 1<<20 {
		return fmt.Errorf("bad fixture DATA length")
	}
	if _, err := io.ReadFull(conn, make([]byte, n-8)); err != nil {
		return err
	}
	payload := append([]byte{0, 0}, []byte(response)...)
	binary.BigEndian.PutUint32(hdr, uint32(len(payload)+8))
	hdr[4] = 6
	_, err := conn.Write(append(hdr, payload...))
	return err
}

func TestDialTNSClosesRejectedHandshake(t *testing.T) {
	host, port, done := loopbackTNS(t, func(conn net.Conn) error {
		if err := readFixtureConnect(conn); err != nil {
			return err
		}
		if _, err := conn.Write([]byte{0, 8, 0, 0, 4, 0, 0, 0}); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err := conn.Read(make([]byte, 1))
		if err != io.EOF {
			return fmt.Errorf("rejected connection not closed: %v", err)
		}
		return nil
	})
	sess, _, opened, err := dialTNS(host, port, "FREEXDB", time.Second)
	if sess != nil {
		defer sess.close()
	}
	if !opened || err == nil || sess != nil {
		t.Fatalf("unexpected rejected result opened=%v sess=%v err=%v", opened, sess, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTNSHTTPRequiresXDBEvidence(t *testing.T) {
	cases := []struct {
		name, response string
		want           bool
	}{
		{"generic 401", "HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\nWWW-Authenticate: Basic realm=\"private\"\r\nContent-Length: 0\r\n\r\n", false},
		{"generic 403", "HTTP/1.1 403 Forbidden\r\nServer: gateway\r\nContent-Length: 0\r\n\r\n", false},
		{"Oracle server", "HTTP/1.1 401 Unauthorized\r\nServer: Oracle XML DB/Oracle Database\r\nContent-Length: 0\r\n\r\n", true},
		{"XDB realm", "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"XDB\"\r\nContent-Length: 0\r\n\r\n", true},
		{"specific servlet", "HTTP/1.1 404 Not Found\r\nContent-Length: 33\r\n\r\nNot a recovery appliance servlet.", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port, done := loopbackTNS(t, func(conn net.Conn) error {
				if err := fixtureHandshake(conn, [4]byte{23, 26, 0x30, 0}); err != nil {
					return err
				}
				return fixtureHTTP(conn, tc.response)
			})
			res := probeTNSSafeOnce(host, port, "FREEXDB", time.Second, false)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if res.XDBReachable != tc.want {
				t.Fatalf("xdb=%v, want %v (status=%d)", res.XDBReachable, tc.want, res.HTTPStatus)
			}
			if res.Version != "23.26.3.0.0" {
				t.Fatalf("lost independent version: %q", res.Version)
			}
		})
	}
}

func TestTNSHTTPTimeoutPreservesHandshakeVersion(t *testing.T) {
	host, port, done := loopbackTNS(t, func(conn net.Conn) error {
		if err := fixtureHandshake(conn, [4]byte{23, 26, 0x30, 0}); err != nil {
			return err
		}
		hdr := make([]byte, 8)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return err
		}
		n := int(binary.BigEndian.Uint32(hdr))
		if n < 10 || n > 1<<20 {
			return fmt.Errorf("bad fixture request")
		}
		if _, err := io.ReadFull(conn, make([]byte, n-8)); err != nil {
			return err
		}
		_, err := conn.Read(make([]byte, 1))
		if err != io.EOF {
			return fmt.Errorf("HTTP timeout connection not closed: %v", err)
		}
		return nil
	})
	res := probeTNSSafeOnce(host, port, "FREEXDB", 150*time.Millisecond, false)
	if res.Version != "23.26.3.0.0" || !res.HandshakeOK || res.XDBReachable || res.Error == "" {
		t.Fatalf("handshake and HTTP evidence conflated: %+v", res)
	}
	if len(res.Trace) == 0 || res.Trace[0].Code != "OPEN" {
		t.Fatalf("successful TCP connection reported failed: %+v", res.Trace)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTNSApplicationOperationDeadline(t *testing.T) {
	for _, tc := range []struct {
		name           string
		read, explicit bool
	}{
		{"application write", false, false}, {"application read", true, false},
		{"shorter explicit write deadline", false, true}, {"shorter explicit read deadline", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			defer right.Close()
			conn := &tnsDeadlineConn{Conn: left, ctx: context.Background(), timeout: 50 * time.Millisecond}
			if tc.explicit {
				conn.timeout = 2 * time.Second
				var err error
				if tc.read {
					err = conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				} else {
					err = conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			// Bound a regressed test independently so a missing deadline cannot hang it.
			watchdog := time.AfterFunc(600*time.Millisecond, func() { _ = left.Close() })
			defer watchdog.Stop()
			start := time.Now()
			var err error
			if tc.read {
				_, err = conn.Read(make([]byte, 1))
			} else {
				err = sendTNSApp(conn, []byte("GET / HTTP/1.1\r\n\r\n"))
			}
			if err == nil {
				t.Fatal("blocked operation unexpectedly succeeded")
			}
			if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
				t.Fatalf("operation deadline missing: %s", elapsed)
			}
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("expected deadline error, got %v", err)
			}
		})
	}
}

func TestDialTNSContextCancellationClosesConnection(t *testing.T) {
	ready := make(chan struct{})
	host, port, done := loopbackTNS(t, func(conn net.Conn) error {
		if err := readFixtureConnect(conn); err != nil {
			return err
		}
		close(ready)
		_, err := conn.Read(make([]byte, 1))
		if err != io.EOF {
			return fmt.Errorf("canceled connection not closed: %v", err)
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-ready:
			cancel()
		case <-ctx.Done():
		}
	}()
	start := time.Now()
	sess, _, opened, err := dialTNSContext(ctx, host, port, "FREEXDB", 2*time.Second)
	if sess != nil {
		defer sess.close()
	}
	if err == nil || !opened || sess != nil {
		t.Fatalf("unexpected canceled result opened=%v sess=%v err=%v", opened, sess, err)
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("cancel ignored: %s", elapsed)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestTNSSafeHonorsOverallTimeout(t *testing.T) {
	host, port, done := loopbackTNS(t, func(conn net.Conn) error {
		if err := readFixtureConnect(conn); err != nil {
			return err
		}
		_, err := conn.Read(make([]byte, 1))
		if err != io.EOF {
			return fmt.Errorf("timed out connection not closed: %v", err)
		}
		return nil
	})
	start := time.Now()
	res := probeTNSSafe(host, port, "FREEXDB", 50*time.Millisecond, false)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("overall timeout exceeded: %s", elapsed)
	}
	if res.XDBReachable {
		t.Fatal("stalled handshake classified as XDB")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
