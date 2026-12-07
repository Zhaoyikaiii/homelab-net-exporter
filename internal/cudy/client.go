package cudy

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Zhaoyikaiii/homelab-net-exporter/internal/config"
)

// Client maintains a pooled SSH connection to the Cudy OpenWrt router.
type Client struct {
	cfg         config.CudyConfig
	hostKeyCB   ssh.HostKeyCallback
	hostKeyAlgs []string
	dialTimeout time.Duration

	mu        sync.Mutex
	sshClient *ssh.Client
}

// NewClient validates known_hosts and constructs a Cudy SSH collector client.
func NewClient(cfg config.CudyConfig, dialTimeout time.Duration) (*Client, error) {
	hostKeyCB, err := knownhosts.New(cfg.KnownHostsFile)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts %s: %w", cfg.KnownHostsFile, err)
	}
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	hostKeyAlgs := loadHostKeyAlgorithms(cfg.KnownHostsFile, cfg.Address, cfg.Port)
	return &Client{
		cfg:         cfg,
		hostKeyCB:   hostKeyCB,
		hostKeyAlgs: hostKeyAlgs,
		dialTimeout: dialTimeout,
	}, nil
}

// Collect executes the OpenWrt probe command over SSH and returns a parsed Snapshot.
func (client *Client) Collect(ctx context.Context) (Snapshot, error) {
	probeCmd := BuildProbeCommand(client.cfg.Services, client.cfg.PingTargets, client.cfg.PingCount)
	output, err := client.runCommand(ctx, probeCmd)
	if err != nil {
		return Snapshot{}, err
	}
	return ParseProbeOutput(output, time.Now())
}

// Close closes any active pooled SSH connection.
func (client *Client) Close() error {
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.sshClient == nil {
		return nil
	}
	err := client.sshClient.Close()
	client.sshClient = nil
	return err
}

func (client *Client) runCommand(ctx context.Context, cmd string) (string, error) {
	client.mu.Lock()
	defer client.mu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		conn, err := client.ensureConnected(ctx)
		if err != nil {
			return "", err
		}
		output, err := runSessionWithContext(ctx, conn, cmd)
		if err == nil {
			return output, nil
		}
		_ = conn.Close()
		client.sshClient = nil
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	return "", fmt.Errorf("ssh command failed after reconnect")
}

func (client *Client) ensureConnected(ctx context.Context) (*ssh.Client, error) {
	if client.sshClient != nil {
		return client.sshClient, nil
	}
	sshCfg := &ssh.ClientConfig{
		User:              client.cfg.Username,
		HostKeyCallback:   client.hostKeyCB,
		HostKeyAlgorithms: client.hostKeyAlgs,
		Timeout:           client.dialTimeout,
		Auth: []ssh.AuthMethod{
			ssh.Password(client.cfg.Password),
			ssh.KeyboardInteractive(func(user string, instruction string, questions []string, echos []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for idx := range questions {
					answers[idx] = client.cfg.Password
				}
				return answers, nil
			}),
		},
	}
	addr := net.JoinHostPort(client.cfg.Address, strconv.Itoa(client.cfg.Port))
	dialer := net.Dialer{Timeout: client.dialTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial cudy ssh %s: %w", addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	client.sshClient = ssh.NewClient(sshConn, chans, reqs)
	return client.sshClient, nil
}

func runSessionWithContext(ctx context.Context, conn *ssh.Client, cmd string) (string, error) {
	session, err := conn.NewSession()
	if err != nil {
		return "", fmt.Errorf("new ssh session: %w", err)
	}
	defer session.Close()

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		done <- session.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = session.Close()
		return "", ctx.Err()
	case err := <-done:
		if err != nil {
			return "", fmt.Errorf("run probe: %w (%s)", err, stderr.String())
		}
		return stdout.String(), nil
	}
}

func loadHostKeyAlgorithms(knownHostsPath string, address string, port int) []string {
	raw, err := os.ReadFile(knownHostsPath)
	if err != nil {
		return nil
	}
	return extractHostKeyAlgorithms(raw, address, port)
}

func extractHostKeyAlgorithms(knownHostsData []byte, address string, port int) []string {
	addrPort := net.JoinHostPort(address, strconv.Itoa(port))
	targetNormalized := knownhosts.Normalize(addrPort)
	targetHost := strings.TrimSpace(address)

	seen := make(map[string]struct{})
	var algorithms []string
	appendAlg := func(alg string) {
		if _, exists := seen[alg]; exists {
			return
		}
		seen[alg] = struct{}{}
		algorithms = append(algorithms, alg)
	}

	rest := knownHostsData
	for len(rest) > 0 {
		_, hosts, pubKey, _, nextRest, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}
		rest = nextRest
		if !matchesKnownHost(hosts, targetHost, targetNormalized) {
			continue
		}
		keyType := pubKey.Type()
		if keyType == ssh.KeyAlgoRSA {
			appendAlg(ssh.KeyAlgoRSASHA512)
			appendAlg(ssh.KeyAlgoRSASHA256)
			appendAlg(ssh.KeyAlgoRSA)
		} else {
			appendAlg(keyType)
		}
	}
	return algorithms
}

func matchesKnownHost(hosts []string, address string, normalizedAddr string) bool {
	for _, host := range hosts {
		if host == address || host == normalizedAddr {
			return true
		}
	}
	return false
}
