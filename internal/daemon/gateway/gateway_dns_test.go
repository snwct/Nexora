// SPDX-License-Identifier: GPL-3.0-or-later

package gateway

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/nexora-net/nexora/internal/config"
	"github.com/nexora-net/nexora/internal/dns"
)

func pickFreeDualPort(t *testing.T) int {
	t.Helper()
	for i := 0; i < 32; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			continue
		}
		port := ln.Addr().(*net.TCPAddr).Port
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		_ = ln.Close()
		if err != nil {
			continue
		}
		_ = pc.Close()
		return port
	}
	t.Fatal("failed to allocate free UDP+TCP localhost port")
	return 0
}

func startTestUpstreamTCPDNS(t *testing.T, answerIP netip.Addr) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock upstream tcp dns: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				if _, err := io.ReadFull(conn, lb[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(lb[:]))
				req := make([]byte, n)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				q, err := dns.ParseQuestion(req)
				if err != nil {
					return
				}
				out := make([]byte, 0, q.EndOff+32)
				out = append(out, req[:q.EndOff]...)
				binary.BigEndian.PutUint16(out[2:4], 0x8180)
				binary.BigEndian.PutUint16(out[4:6], 1)
				binary.BigEndian.PutUint16(out[6:8], 1)
				binary.BigEndian.PutUint16(out[8:10], 0)
				binary.BigEndian.PutUint16(out[10:12], 0)
				out = append(out, 0xc0, 0x0c)
				var rr [10]byte
				binary.BigEndian.PutUint16(rr[0:2], dns.TypeA)
				binary.BigEndian.PutUint16(rr[2:4], dns.ClassIN)
				binary.BigEndian.PutUint32(rr[4:8], 120)
				binary.BigEndian.PutUint16(rr[8:10], 4)
				out = append(out, rr[:]...)
				a4 := answerIP.As4()
				out = append(out, a4[:]...)

				var ob [2]byte
				binary.BigEndian.PutUint16(ob[:], uint16(len(out)))
				_, _ = conn.Write(ob[:])
				_, _ = conn.Write(out)
			}(c)
		}
	}()
	return "tcp://" + ln.Addr().String(), func() { _ = ln.Close() }
}

func TestGatewayDaemonPlainUDPTCPDNSAndReload(t *testing.T) {
	up1, stop1 := startTestUpstreamTCPDNS(t, netip.MustParseAddr("198.51.100.11"))
	defer stop1()
	up2, stop2 := startTestUpstreamTCPDNS(t, netip.MustParseAddr("198.51.100.22"))
	defer stop2()

	dnsPort := pickFreeDualPort(t)
	dnsListen := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	makeCfg := func(ver uint32, upstream string) *config.Config {
		raw := fmt.Sprintf(`{
  "version": %d,
  "role": "gateway",
  "identity": {
    "key_ref": "gw-test",
    "gateway_id": "22222222222222222222222222222222",
    "network_domain": 1,
    "listen_tcp": "127.0.0.1:14433",
    "listen_udp": "127.0.0.1:14433"
  },
  "peers": [
    {
      "key_ref": "edge-1",
      "edge_id": "11111111111111111111111111111111",
      "handle": "3333333333333333",
      "psk": "44444444444444444444444444444444",
      "network_domain": 1,
      "allowed_egresses": [1],
      "allowed_prefixes": ["192.168.1.0/24"]
    }
  ],
  "egresses": [
    {
      "id": 1, "name": "eg-1", "epoch": 1,
      "tun_name": "nexora0", "tun_mtu": 1280, "tun_addr_v4": "100.64.200.1/30",
      "snat_interface": "eth0", "ipv6_mode": "disabled",
      "uplink_bps": 100000000, "downlink_bps": 100000000
    }
  ],
  "dns": {
    "enabled": true,
    "listen_addr": %q,
    "protocol": "both",
    "upstreams": [%q]
  },
  "platform": { "enable_linux_net": false },
  "observability": { "listen_addr": "127.0.0.1:19481" }
}`, ver, dnsListen, upstream)
		cfg, err := config.Parse([]byte(raw))
		if err != nil {
			t.Fatalf("Parse gateway config: %v", err)
		}
		return cfg
	}

	gw, err := NewGatewayDaemon(makeCfg(1, up1))
	if err != nil {
		t.Fatalf("NewGatewayDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := gw.dnsFwd.Start(ctx); err != nil {
		cancel()
		t.Fatalf("dnsFwd.Start: %v", err)
	}
	defer func() {
		cancel()
		gw.dnsFwd.Wait()
	}()

	// Query over UDP from loopback (auto-allowed by GatewayDaemon.buildDNSConfig).
	uConn, err := net.DialTimeout("udp", gw.dnsFwd.UDPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway dns udp: %v", err)
	}
	defer uConn.Close()
	_ = uConn.SetDeadline(time.Now().Add(3 * time.Second))
	q1, _ := dns.BuildQuery(11, "svc.example.com", dns.TypeA)
	if _, err := uConn.Write(q1); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 1024)
	n, err := uConn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	ips, rc, err := dns.ExtractAnswerIPs(buf[:n])
	if err != nil || rc != dns.RCodeNoError || len(ips) != 1 || ips[0].Addr.String() != "198.51.100.11" {
		t.Fatalf("unexpected initial gateway DNS answer: ips=%+v rc=%d err=%v", ips, rc, err)
	}

	// Hot-reload upstream to up2 and query over TCP -> expects new IP 198.51.100.22.
	diff, err := gw.ApplyReload(makeCfg(2, up2))
	if err != nil || diff.RequiresDaemonRestart {
		t.Fatalf("ApplyReload gateway DNS upstream failed: diff=%+v err=%v", diff, err)
	}

	tConn, err := net.DialTimeout("tcp", gw.dnsFwd.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial gateway dns tcp: %v", err)
	}
	defer tConn.Close()
	_ = tConn.SetDeadline(time.Now().Add(3 * time.Second))
	q2, _ := dns.BuildQuery(22, "svc.example.com", dns.TypeA)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(q2)))
	_, _ = tConn.Write(lb[:])
	_, _ = tConn.Write(q2)
	var rb [2]byte
	if _, err := io.ReadFull(tConn, rb[:]); err != nil {
		t.Fatalf("tcp read len: %v", err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(rb[:]))
	if _, err := io.ReadFull(tConn, resp); err != nil {
		t.Fatalf("tcp read body: %v", err)
	}
	ips2, rc2, err := dns.ExtractAnswerIPs(resp)
	if err != nil || rc2 != dns.RCodeNoError || len(ips2) != 1 || ips2[0].Addr.String() != "198.51.100.22" {
		t.Fatalf("unexpected reloaded gateway TCP DNS answer: ips=%+v rc=%d err=%v", ips2, rc2, err)
	}

	st := gw.Status()
	if !st.DNS.Enabled || !st.DNS.ListenUDP || !st.DNS.ListenTCP || st.DNS.UDPQueries != 1 || st.DNS.TCPQueries != 1 {
		t.Fatalf("unexpected GatewayDaemon.Status().DNS: %+v", st.DNS)
	}
}
