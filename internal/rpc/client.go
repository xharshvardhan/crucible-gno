package rpc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Known Gno.land network RPC endpoints.
const (
	OnyxRPC    = "https://rpc.onyx.testnets.gno.land:443"
	MainnetRPC = "https://rpc.gno.land:443"
	LocalRPC   = "http://127.0.0.1:26657"
)

// ResolveEndpoint maps friendly profile names ("onyx", "testnet", "mainnet", "local")
// to canonical Tendermint2 RPC base URLs.
func ResolveEndpoint(profileOrURL string) string {
	switch strings.ToLower(strings.TrimSpace(profileOrURL)) {
	case "", "onyx", "testnet":
		return OnyxRPC
	case "mainnet", "gnoland-1":
		return MainnetRPC
	case "local", "dev", "gnodev":
		return LocalRPC
	default:
		return strings.TrimRight(profileOrURL, "/")
	}
}

// Client queries a live Gno.land Tendermint2 JSON-RPC endpoint using stdlib HTTP.
type Client struct {
	Endpoint   string
	HTTPClient *http.Client
}

// NewClient constructs a Client for a profile name or full RPC URL.
func NewClient(profileOrURL string) *Client {
	return &Client{
		Endpoint: ResolveEndpoint(profileOrURL),
		HTTPClient: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

// NodeStatus holds core chain health metadata returned by /status.
type NodeStatus struct {
	Network           string `json:"network"`
	Version           string `json:"version"`
	Moniker           string `json:"moniker"`
	LatestBlockHeight string `json:"latest_block_height"`
	LatestBlockTime   string `json:"latest_block_time"`
	CatchingUp        bool   `json:"catching_up"`
}

// FuncParam describes one parameter of an exported Gno realm function from vm/qfuncs.
type FuncParam struct {
	Name  string `json:"Name"`
	Type  string `json:"Type"`
	Value string `json:"Value"`
}

// FuncSignature describes one exported function returned by vm/qfuncs.
type FuncSignature struct {
	FuncName string      `json:"FuncName"`
	Params   []FuncParam `json:"Params"`
	Results  []FuncParam `json:"Results"`
}

// FetchedPackage bundles the complete on-chain snapshot of a live Gno realm/package.
type FetchedPackage struct {
	PkgPath    string            `json:"pkg_path"`
	Endpoint   string            `json:"endpoint"`
	Network    string            `json:"network"`
	Height     string            `json:"height"`
	SourceHash string            `json:"source_hash"`
	Files      map[string]string `json:"files"`
	Functions  []FuncSignature   `json:"functions,omitempty"`
	Rendered   string            `json:"rendered,omitempty"`
}

// Status retrieves live chain status from /status.
func (c *Client) Status(ctx context.Context) (NodeStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Endpoint+"/status", nil)
	if err != nil {
		return NodeStatus{}, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return NodeStatus{}, fmt.Errorf("rpc status request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return NodeStatus{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return NodeStatus{}, fmt.Errorf("rpc status HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var envelope struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
				Version string `json:"version"`
				Moniker string `json:"moniker"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockHeight string `json:"latest_block_height"`
				LatestBlockTime   string `json:"latest_block_time"`
				CatchingUp        bool   `json:"catching_up"`
			} `json:"sync_info"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return NodeStatus{}, fmt.Errorf("decode status JSON: %w", err)
	}
	if envelope.Error != nil {
		return NodeStatus{}, fmt.Errorf("rpc error %d: %s (%s)", envelope.Error.Code, envelope.Error.Message, envelope.Error.Data)
	}
	return NodeStatus{
		Network:           envelope.Result.NodeInfo.Network,
		Version:           envelope.Result.NodeInfo.Version,
		Moniker:           envelope.Result.NodeInfo.Moniker,
		LatestBlockHeight: envelope.Result.SyncInfo.LatestBlockHeight,
		LatestBlockTime:   envelope.Result.SyncInfo.LatestBlockTime,
		CatchingUp:        envelope.Result.SyncInfo.CatchingUp,
	}, nil
}

// ABCIQuery invokes /abci_query?path="<path>"&data=0x<hex> and decodes ResponseBase.Data.
func (c *Client) ABCIQuery(ctx context.Context, path, data string) ([]byte, error) {
	hexData := "0x" + hex.EncodeToString([]byte(data))
	u := fmt.Sprintf("%s/abci_query?path=%s&data=%s",
		c.Endpoint,
		url.QueryEscape(`"`+path+`"`),
		hexData,
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("abci_query %s failed: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("abci_query %s HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var envelope struct {
		Result struct {
			Response struct {
				ResponseBase struct {
					Error any    `json:"Error"`
					Data  string `json:"Data"`
					Log   string `json:"Log"`
				} `json:"ResponseBase"`
			} `json:"response"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    string `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("decode abci_query response: %w", err)
	}
	if envelope.Error != nil {
		return nil, fmt.Errorf("abci rpc error %d: %s (%s)", envelope.Error.Code, envelope.Error.Message, envelope.Error.Data)
	}
	rb := envelope.Result.Response.ResponseBase
	if rb.Error != nil {
		firstLine := strings.Split(strings.TrimSpace(rb.Log), "\n")[0]
		return nil, fmt.Errorf("vm error querying %s(%s): %s", path, data, firstLine)
	}
	if rb.Data == "" {
		return nil, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(rb.Data)
	if err != nil {
		return nil, fmt.Errorf("decode abci base64 data: %w", err)
	}
	return decoded, nil
}

// ListFiles lists all files stored on-chain for pkgPath via vm/qfile.
func (c *Client) ListFiles(ctx context.Context, pkgPath string) ([]string, error) {
	raw, err := c.ABCIQuery(ctx, "vm/qfile", strings.TrimRight(pkgPath, "/"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	sort.Strings(out)
	return out, nil
}

// GetFile fetches a single on-chain source file via vm/qfile.
func (c *Client) GetFile(ctx context.Context, fullFilePath string) (string, error) {
	raw, err := c.ABCIQuery(ctx, "vm/qfile", fullFilePath)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// QueryFuncs retrieves exported function signatures via vm/qfuncs.
func (c *Client) QueryFuncs(ctx context.Context, pkgPath string) ([]FuncSignature, error) {
	raw, err := c.ABCIQuery(ctx, "vm/qfuncs", strings.TrimRight(pkgPath, "/"))
	if err != nil {
		return nil, err
	}
	var sigs []FuncSignature
	if len(raw) == 0 {
		return sigs, nil
	}
	if err := json.Unmarshal(raw, &sigs); err != nil {
		return nil, fmt.Errorf("decode vm/qfuncs JSON: %w", err)
	}
	return sigs, nil
}

// QueryRender evaluates Render(renderPath) on a live realm via vm/qrender.
func (c *Client) QueryRender(ctx context.Context, pkgPath, renderPath string) (string, error) {
	arg := strings.TrimRight(pkgPath, "/") + ":" + strings.TrimPrefix(renderPath, "/")
	raw, err := c.ABCIQuery(ctx, "vm/qrender", arg)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// FetchPackage fetches every source file, exported function signatures, optional Render(""),
// and computes the canonical deterministic SHA-256 SourceHash for a live Gno realm/package.
func (c *Client) FetchPackage(ctx context.Context, pkgPath string) (*FetchedPackage, error) {
	pkgPath = strings.TrimRight(strings.TrimSpace(pkgPath), "/")
	if pkgPath == "" {
		return nil, fmt.Errorf("pkgPath must not be empty")
	}

	status, _ := c.Status(ctx)
	fileNames, err := c.ListFiles(ctx, pkgPath)
	if err != nil {
		return nil, err
	}
	if len(fileNames) == 0 {
		return nil, fmt.Errorf("no files found on-chain for %s", pkgPath)
	}

	files := make(map[string]string, len(fileNames))
	for _, name := range fileNames {
		content, err := c.GetFile(ctx, pkgPath+"/"+name)
		if err != nil {
			return nil, fmt.Errorf("fetch %s/%s: %w", pkgPath, name, err)
		}
		files[name] = content
	}

	funcs, _ := c.QueryFuncs(ctx, pkgPath)
	rendered, _ := c.QueryRender(ctx, pkgPath, "")

	return &FetchedPackage{
		PkgPath:    pkgPath,
		Endpoint:   c.Endpoint,
		Network:    status.Network,
		Height:     status.LatestBlockHeight,
		SourceHash: HashFiles(files),
		Files:      files,
		Functions:  funcs,
		Rendered:   rendered,
	}, nil
}

// HashFiles computes a canonical deterministic SHA-256 hex hash over a map of filename->content.
func HashFiles(files map[string]string) string {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{0})
		h.Write([]byte(files[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}
