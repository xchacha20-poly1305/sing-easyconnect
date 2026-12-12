package easyconnect

import (
	"cmp"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const maximumResponseLength = 8 << 20

func parseServerURL(server string) (*url.URL, error) {
	if !strings.Contains(server, "://") {
		server = "https://" + server
	}
	serverURL, err := url.Parse(server)
	if err != nil {
		return nil, E.Cause(err, "parse easyconnect server")
	}
	if serverURL.Scheme != "https" || serverURL.Hostname() == "" {
		return nil, E.New("server must be an HTTPS host")
	}
	if serverURL.User != nil {
		return nil, E.New("server must not contain URL user information")
	}
	if serverURL.RawQuery != "" || serverURL.Fragment != "" {
		return nil, E.New("server must not contain a query or fragment")
	}
	serverURL.Path = strings.TrimSuffix(serverURL.Path, "/")
	return serverURL, nil
}

func (c *Client) serverDestination() M.Socksaddr {
	port := cmp.Or(c.serverURL.Port(), "443")
	return M.ParseSocksaddr(net.JoinHostPort(c.serverURL.Hostname(), port))
}

func newHTTPTransport(dialer N.Dialer, tlsConfig *tls.Config) *http.Transport {
	transportTLSConfig := tlsConfig.Clone()
	transportTLSConfig.NextProtos = []string{"http/1.1"}
	return &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
		ForceAttemptHTTP2:  false,
		TLSClientConfig:    transportTLSConfig,
		DisableCompression: true,
	}
}

func newHTTPClient(transport *http.Transport) (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, E.Cause(err, "create easyconnect cookie jar")
	}
	return &http.Client{
		Transport: transport,
		Jar:       jar,
		CheckRedirect: func(request *http.Request, previousRequests []*http.Request) error {
			return E.New("unexpected redirect to ", request.URL.Redacted())
		},
	}, nil
}

func (c *Client) endpointURL(path string, query url.Values) string {
	endpoint := *c.serverURL
	endpoint.Path = c.serverURL.Path + path
	endpoint.RawQuery = query.Encode()
	return endpoint.String()
}

func requestXML(ctx context.Context, httpClient *http.Client, method string, endpoint string, body url.Values) (*xmlElement, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = strings.NewReader(body.Encode())
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "*/*")
	request.Header.Set("User-Agent", "")
	if body != nil {
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, E.New("unexpected HTTP status ", response.Status)
	}
	document, err := parseXMLDocument(io.LimitReader(response.Body, maximumResponseLength))
	if err != nil {
		return nil, err
	}
	return document, nil
}
