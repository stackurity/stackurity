package notify

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"strings"
	"testing"
)

// authSMTP is a mail server on a pipe that advertises the given AUTH
// mechanisms and records which one the client used and the credentials it
// sent. It answers AUTH PLAIN or LOGIN only when advertised, the way
// Exchange Online HVE answers "504 5.7.4 Unrecognized authentication type"
// to AUTH PLAIN when it offers only LOGIN and XOAUTH2.
type authSMTP struct {
	mechs      string
	used       string
	user, pass string
	sent       bool
}

func (f *authSMTP) sender() *Sender {
	return &Sender{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r := bufio.NewReader(server)
			say := func(l string) { server.Write([]byte(l + "\r\n")) }
			read := func() (string, bool) {
				line, err := r.ReadString('\n')
				if err != nil {
					return "", false
				}
				return strings.TrimRight(line, "\r\n"), true
			}
			decode := func(s string) string {
				b, _ := base64.StdEncoding.DecodeString(s)
				return string(b)
			}
			offered := func(m string) bool {
				for _, x := range strings.Fields(f.mechs) {
					if strings.EqualFold(x, m) {
						return true
					}
				}
				return false
			}
			say("220 test")
			inData := false
			for {
				line, ok := read()
				if !ok {
					return
				}
				if inData {
					if line == "." {
						inData = false
						f.sent = true
						say("250 queued")
					}
					continue
				}
				switch cmd := strings.ToUpper(line); {
				case strings.HasPrefix(cmd, "EHLO"):
					say("250-test")
					if f.mechs != "" {
						say("250-AUTH " + f.mechs)
					}
					say("250 8BITMIME")
				case strings.HasPrefix(cmd, "AUTH PLAIN"):
					if !offered("PLAIN") {
						say("504 5.7.4 Unrecognized authentication type")
						continue
					}
					f.used = "PLAIN"
					parts := strings.Split(decode(strings.TrimSpace(line[len("AUTH PLAIN"):])), "\x00")
					if len(parts) == 3 {
						f.user, f.pass = parts[1], parts[2]
					}
					say("235 ok")
				case strings.HasPrefix(cmd, "AUTH LOGIN"):
					if !offered("LOGIN") {
						say("504 5.7.4 Unrecognized authentication type")
						continue
					}
					f.used = "LOGIN"
					say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
					u, ok := read()
					if !ok {
						return
					}
					say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
					p, ok := read()
					if !ok {
						return
					}
					f.user, f.pass = decode(u), decode(p)
					say("235 2.7.0 Authentication successful")
				case strings.HasPrefix(cmd, "AUTH"):
					say("504 5.7.4 Unrecognized authentication type")
				case cmd == "DATA":
					inData = true
					say("354 go")
				case cmd == "QUIT":
					say("221 bye")
					return
				default:
					say("250 ok")
				}
			}
		}()
		return client, nil
	}}
}

// The host is localhost so that the credentials may go without TLS over
// the test pipe, as net/smtp allows for PLAIN.
func authConfig() ChannelConfig {
	return ChannelConfig{Host: "localhost", Port: 587, TLS: "none", Username: "alerts@example.org",
		From: "alerts@example.org", To: []string{"dana@example.org"}}
}

func TestSendEmailUsesAuthLoginWhenPlainIsNotOffered(t *testing.T) {
	f := &authSMTP{mechs: "LOGIN XOAUTH2"}
	if err := f.sender().sendEmail(context.Background(), authConfig(), "s3cret", Message{Event: "test", Title: "Test"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if f.used != "LOGIN" || f.user != "alerts@example.org" || f.pass != "s3cret" || !f.sent {
		t.Errorf("used %q user %q pass %q sent %v", f.used, f.user, f.pass, f.sent)
	}
}

func TestSendEmailPrefersAuthPlain(t *testing.T) {
	f := &authSMTP{mechs: "LOGIN PLAIN"}
	if err := f.sender().sendEmail(context.Background(), authConfig(), "s3cret", Message{Event: "test", Title: "Test"}); err != nil {
		t.Fatalf("send: %v", err)
	}
	if f.used != "PLAIN" || f.user != "alerts@example.org" || f.pass != "s3cret" || !f.sent {
		t.Errorf("used %q user %q pass %q sent %v", f.used, f.user, f.pass, f.sent)
	}
}

func TestSendEmailNoSupportedAuthMechanism(t *testing.T) {
	f := &authSMTP{mechs: "XOAUTH2 GSSAPI"}
	err := f.sender().sendEmail(context.Background(), authConfig(), "s3cret", Message{Event: "test", Title: "Test"})
	if err == nil || !strings.Contains(err.Error(), "XOAUTH2 GSSAPI") || !strings.Contains(err.Error(), "LOGIN") {
		t.Fatalf("err = %v, want one naming the offered and supported mechanisms", err)
	}
	if f.used != "" || f.sent {
		t.Errorf("used %q sent %v", f.used, f.sent)
	}
}

// LOGIN, like PLAIN, never sends the password in clear text to a server
// other than localhost.
func TestSendEmailAuthLoginRefusesClearText(t *testing.T) {
	f := &authSMTP{mechs: "LOGIN"}
	c := authConfig()
	c.Host = "smtp.example.org"
	err := f.sender().sendEmail(context.Background(), c, "s3cret", Message{Event: "test", Title: "Test"})
	if err == nil {
		t.Fatal("sent credentials without TLS")
	}
	if f.pass != "" || f.sent {
		t.Errorf("password %q reached the server, sent %v", f.pass, f.sent)
	}
}
