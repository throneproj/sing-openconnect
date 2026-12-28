package test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	openconnect "github.com/sagernet/sing-openconnect"
)

const camouflageSecret = "my%20secret=1+x"

// camouflagedGateway follows ocserv: the first GET or POST of every TLS connection has to carry the secret as its query, /auth is the action of each form.
type camouflagedGateway struct {
	listener net.Listener
	realm    bool
	redirect string

	access      sync.Mutex
	targets     []string
	connections []net.Conn
}

func startCamouflagedGateway(t *testing.T, gateway *camouflagedGateway) *camouflagedGateway {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "camouflage"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	gateway.listener, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		gateway.listener.Close()
		gateway.dropConnections()
	})
	go func() {
		for {
			conn, acceptErr := gateway.listener.Accept()
			if acceptErr != nil {
				return
			}
			gateway.access.Lock()
			gateway.connections = append(gateway.connections, conn)
			gateway.access.Unlock()
			go gateway.serve(conn)
		}
	}()
	return gateway
}

func (g *camouflagedGateway) address(host string) string {
	_, port, _ := net.SplitHostPort(g.listener.Addr().String())
	return net.JoinHostPort(host, port)
}

func (g *camouflagedGateway) dropConnections() {
	g.access.Lock()
	defer g.access.Unlock()
	for _, conn := range g.connections {
		conn.Close()
	}
	g.connections = nil
}

func (g *camouflagedGateway) requestTargets() []string {
	g.access.Lock()
	defer g.access.Unlock()
	return append([]string(nil), g.targets...)
}

func (g *camouflagedGateway) serve(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	passed := false
	for {
		request, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return
		}
		g.access.Lock()
		g.targets = append(g.targets, request.Method+" "+request.RequestURI)
		g.access.Unlock()
		if request.Method == http.MethodConnect {
			cookie, _ := request.Cookie("webvpn")
			if cookie == nil || cookie.Value != "session" {
				fmt.Fprint(conn, "HTTP/1.1 503 Service Unavailable\r\n\r\n")
				return
			}
			fmt.Fprint(conn, "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 192.168.77.2\r\nX-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-MTU: 1400\r\n\r\n")
			_, _ = io.Copy(io.Discard, reader)
			return
		}
		if g.redirect != "" {
			fmt.Fprintf(conn, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n", g.redirect)
			continue
		}
		path, query, _ := strings.Cut(request.RequestURI, "?")
		if !passed && query != camouflageSecret {
			if g.realm {
				fmt.Fprint(conn, "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n")
			} else {
				fmt.Fprint(conn, "HTTP/1.1 404 Not found\r\nContent-Length: 0\r\n\r\n")
			}
			return
		}
		passed = true
		if path != "/" && path != "/auth" {
			fmt.Fprint(conn, "HTTP/1.1 404 Not found\r\nContent-Length: 0\r\n\r\n")
			return
		}
		header := ""
		form := `<auth id="main"><message>Please enter your username.</message><form method="post" action="/auth"><input type="text" name="username" label="Username:"/></form></auth>`
		if strings.Contains(string(body), "tost") {
			header = "Set-Cookie: webvpn=session; Secure\r\n"
			form = `<auth id="success"><title>SSL VPN Service</title></auth>`
		} else if strings.Contains(string(body), "test") {
			form = `<auth id="main"><message>Please enter your password.</message><form method="post" action="/auth"><input type="password" name="password" label="Password:"/></form></auth>`
		}
		if request.Header.Get("X-Aggregate-Auth") == "1" {
			form = `<config-auth client="vpn" type="auth-request">` + form + `</config-auth>`
		}
		form = `<?xml version="1.0" encoding="UTF-8"?>` + form
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n%sContent-Length: %d\r\n\r\n%s", header, len(form), form)
		if request.Close {
			return
		}
	}
}

func connectCamouflaged(t *testing.T, options openconnect.ClientOptions, answer func(client *openconnect.Client, challenge *openconnect.AuthChallenge)) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	options.Context = ctx
	options.Username = "test"
	options.NoUDP = true
	options.LocalHostname = "device"
	options.TLSConfig = openconnect.ClientTLSOptions{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
	client, err := openconnect.NewClient(options)
	if err != nil {
		return err
	}
	defer client.Close()
	err = client.Start()
	if err != nil {
		return err
	}
	if answer != nil {
		go func() {
			for ctx.Err() == nil {
				updated := client.AuthChallengeUpdated()
				if challenge := client.PendingAuthChallenge(); challenge != nil {
					answer(client, challenge)
				}
				select {
				case <-updated:
				case <-ctx.Done():
				}
			}
		}()
	}
	return client.WaitReady(ctx)
}

func requireSecretEverywhere(t *testing.T, gateway *camouflagedGateway) {
	t.Helper()
	for _, target := range gateway.requestTargets() {
		if !strings.HasPrefix(target, http.MethodConnect) && !strings.HasSuffix(target, "?"+camouflageSecret) {
			t.Errorf("request without the secret: %s", target)
		}
	}
}

func TestAnyConnectCamouflage(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/", ""} {
		for _, noKeepAlive := range []bool{false, true} {
			for _, legacy := range []bool{false, true} {
				t.Run(fmt.Sprintf("path=%q,noKeepAlive=%v,legacy=%v", path, noKeepAlive, legacy), func(t *testing.T) {
					t.Parallel()
					gateway := startCamouflagedGateway(t, &camouflagedGateway{realm: true})
					err := connectCamouflaged(t, openconnect.ClientOptions{
						Server:                "https://" + gateway.address("127.0.0.1") + path + "?" + camouflageSecret,
						Password:              "tost",
						HTTPKeepAliveDisabled: noKeepAlive,
						XMLPostDisabled:       legacy,
					}, nil)
					if err != nil {
						t.Fatal(err, gateway.requestTargets())
					}
					requireSecretEverywhere(t, gateway)
				})
			}
		}
	}
}

func TestAnyConnectCamouflageConnectionLostAtPrompt(t *testing.T) {
	t.Parallel()
	gateway := startCamouflagedGateway(t, &camouflagedGateway{realm: true})
	err := connectCamouflaged(t, openconnect.ClientOptions{
		Server: gateway.address("127.0.0.1") + "/?" + camouflageSecret,
	}, func(client *openconnect.Client, challenge *openconnect.AuthChallenge) {
		gateway.dropConnections()
		time.Sleep(200 * time.Millisecond)
		values := make(map[string]string)
		for _, field := range challenge.Form.Fields {
			values[field.SubmissionKey] = "tost"
		}
		_ = client.CompleteAuthChallenge(challenge.ID, openconnect.AuthResponse{Form: &openconnect.AuthFormResponse{Values: values}})
	})
	if err != nil {
		t.Fatal(err, gateway.requestTargets())
	}
	requireSecretEverywhere(t, gateway)
}

func TestAnyConnectCamouflageRejected(t *testing.T) {
	t.Parallel()
	for _, realm := range []bool{false, true} {
		for _, query := range []string{"", "?wrong"} {
			t.Run(fmt.Sprintf("realm=%v,query=%q", realm, query), func(t *testing.T) {
				t.Parallel()
				gateway := startCamouflagedGateway(t, &camouflagedGateway{realm: realm})
				start := time.Now()
				err := connectCamouflaged(t, openconnect.ClientOptions{Server: gateway.address("127.0.0.1") + "/" + query, Password: "tost"}, nil)
				if err == nil || time.Since(start) > 5*time.Second {
					t.Fatal("expected a quick refusal, got ", err)
				}
			})
		}
	}
}

func TestAnyConnectCamouflageSecretStaysOnHost(t *testing.T) {
	t.Parallel()
	other := startCamouflagedGateway(t, &camouflagedGateway{realm: true})
	gateway := startCamouflagedGateway(t, &camouflagedGateway{redirect: "https://" + other.address("localhost") + "/"})
	_ = connectCamouflaged(t, openconnect.ClientOptions{Server: gateway.address("127.0.0.1") + "/?" + camouflageSecret, Password: "tost"}, nil)
	targets := other.requestTargets()
	if len(targets) == 0 {
		t.Fatal("the redirect was not followed")
	}
	for _, target := range targets {
		if strings.Contains(target, "?") {
			t.Errorf("the secret went to another host: %s", target)
		}
	}
}

func TestServerQueryRefused(t *testing.T) {
	t.Parallel()
	for _, flavor := range []string{openconnect.FlavorGP, openconnect.FlavorFortinet, openconnect.FlavorF5, openconnect.FlavorPulse, openconnect.FlavorNC} {
		_, err := openconnect.NewClient(openconnect.ClientOptions{Context: context.Background(), Server: "vpn.example.com/?secret", Flavor: flavor})
		if err == nil {
			t.Error("query accepted with ", flavor)
		}
	}
	_, err := openconnect.NewClient(openconnect.ClientOptions{Context: context.Background(), Server: "vpn.example.com/#secret"})
	if err == nil {
		t.Error("fragment accepted")
	}
}
