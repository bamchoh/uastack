package uasc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bamchoh/uastack/ua"
	"github.com/bamchoh/uastack/uacp"
)

// A server that offers only secure endpoints still accepts a channel with
// SecurityPolicy None, for the discovery services only: clients (UaExpert,
// asyncua, the OPC Foundation client) read the endpoints over it before they
// connect securely. This is what the OPC Foundation stack does.
func TestDiscoveryOnlyChannel(t *testing.T) {
	tc := testCredentials(t)
	cfg := &Config{
		Credentials: tc.forPolicy,
		IsAllowed: func(p string, m ua.MessageSecurityMode) bool {
			return p == SecurityPolicyBasic256Sha256 && m == ua.MessageSecurityModeSignAndEncrypt
		},
		MinTokenLifetime: 1000, MaxTokenLifetime: 3_600_000,
	}
	url := startEchoServer(t, cfg)
	open := func(t *testing.T) *ClientChannel {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := uacp.Dial(ctx, url, uacp.ClientLimits{})
		if err != nil {
			t.Fatal(err)
		}
		ch, err := OpenClientChannel(ctx, conn, ClientConfig{SecurityPolicyURI: SecurityPolicyNone, SecurityMode: ua.MessageSecurityModeNone})
		if err != nil {
			t.Fatalf("None channel for discovery: %v", err)
		}
		t.Cleanup(func() { _ = ch.Close() })
		return ch
	}
	send := func(t *testing.T, ch *ClientChannel, req ua.Structure) (ua.Structure, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return ch.Send(ctx, req)
	}
	// result returns the ServiceResult of a ServiceFault (the echo server
	// answers every request but Read with BadServiceUnsupported, so a request
	// that reached it is told apart from one the channel refused).
	result := func(t *testing.T, msg ua.Structure, err error) ua.StatusCode {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		f, ok := msg.(*ua.ServiceFault)
		if !ok {
			t.Fatalf("response %T, want ServiceFault", msg)
		}
		return f.ResponseHeader.ServiceResult
	}
	status := func(t *testing.T, ch *ClientChannel, req ua.Structure) ua.StatusCode {
		t.Helper()
		msg, err := send(t, ch, req)
		return result(t, msg, err)
	}
	getEndpoints := &ua.GetEndpointsRequest{RequestHeader: ua.RequestHeader{RequestHandle: 7}, EndpointUrl: url}

	t.Run("discovery services pass, others are refused", func(t *testing.T) {
		ch := open(t)
		for _, req := range []ua.Structure{getEndpoints, &ua.FindServersRequest{}, &ua.FindServersOnNetworkRequest{}} {
			if got := status(t, ch, req); got != ua.StatusBadServiceUnsupported {
				t.Errorf("%T: %v, want it to reach the server", req, got)
			}
		}
		msg, err := send(t, ch, &ua.ReadRequest{RequestHeader: ua.RequestHeader{RequestHandle: 42},
			NodesToRead: []ua.ReadValueId{{NodeId: ua.NewNumericNodeId(0, 1), AttributeId: 13}}})
		if got := result(t, msg, err); got != ua.StatusBadSecurityPolicyRejected {
			t.Errorf("Read: %v, want BadSecurityPolicyRejected", got)
		}
		if h := msg.(*ua.ServiceFault).ResponseHeader.RequestHandle; h != 42 {
			t.Errorf("request handle %d, want 42", h)
		}
		if got := status(t, ch, &ua.CreateSessionRequest{}); got != ua.StatusBadSecurityPolicyRejected {
			t.Errorf("CreateSession: %v, want BadSecurityPolicyRejected", got)
		}
		// A refused request in one chunk leaves the channel open.
		if got := status(t, ch, getEndpoints); got != ua.StatusBadServiceUnsupported {
			t.Errorf("GetEndpoints after a refused request: %v", got)
		}
	})

	t.Run("a refused request in several chunks closes the channel", func(t *testing.T) {
		ch := open(t)
		big := &ua.ReadRequest{}
		for i := 0; i < 10000; i++ {
			big.NodesToRead = append(big.NodesToRead, ua.ReadValueId{NodeId: ua.NewNumericNodeId(0, uint32(i)), AttributeId: 13})
		}
		msg, err := send(t, ch, big)
		if err == nil && result(t, msg, err) != ua.StatusBadSecurityPolicyRejected {
			t.Errorf("chunked Read: %v", msg)
		}
		waitClosed(t, ch)
	})

	t.Run("a discovery request over 65535 bytes closes the channel", func(t *testing.T) {
		ch := open(t)
		big := &ua.GetEndpointsRequest{EndpointUrl: url}
		for i := 0; i < 20000; i++ {
			big.LocaleIds = append(big.LocaleIds, "en-US")
		}
		_, _ = send(t, ch, big)
		waitClosed(t, ch)
	})

	t.Run("secure channels are not affected", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := uacp.Dial(ctx, url, uacp.ClientLimits{})
		if err != nil {
			t.Fatal(err)
		}
		ch, err := OpenClientChannel(ctx, conn, ClientConfig{
			SecurityPolicyURI: SecurityPolicyBasic256Sha256, SecurityMode: ua.MessageSecurityModeSignAndEncrypt,
			Local: tc.rsa, RemoteCertificate: tc.rsa.Certificate,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ch.Close()
		if err := readN(ctx, ch, 3); err != nil {
			t.Errorf("Read on the secure channel: %v", err)
		}
	})
}

// When the server offers None, a None channel is an ordinary channel.
func TestNoneChannelWhenOffered(t *testing.T) {
	cfg := &Config{
		IsAllowed:        func(p string, _ ua.MessageSecurityMode) bool { return p == SecurityPolicyNone },
		MinTokenLifetime: 1000, MaxTokenLifetime: 3_600_000,
	}
	url := startEchoServer(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := uacp.Dial(ctx, url, uacp.ClientLimits{})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := OpenClientChannel(ctx, conn, ClientConfig{SecurityPolicyURI: SecurityPolicyNone, SecurityMode: ua.MessageSecurityModeNone})
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	if err := readN(ctx, ch, 3); err != nil {
		t.Errorf("Read: %v", err)
	}
}

func waitClosed(t *testing.T, ch *ClientChannel) {
	t.Helper()
	select {
	case <-ch.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not close the channel")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := ch.Send(ctx, &ua.GetEndpointsRequest{}); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Send after close: %v, want a closed channel error", err)
	}
}
