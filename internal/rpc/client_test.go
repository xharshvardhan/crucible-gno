package rpc

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolveEndpoint(t *testing.T) {
	if got := ResolveEndpoint("onyx"); got != OnyxRPC {
		t.Fatalf("expected %s, got %s", OnyxRPC, got)
	}
	if got := ResolveEndpoint("mainnet"); got != MainnetRPC {
		t.Fatalf("expected %s, got %s", MainnetRPC, got)
	}
	if got := ResolveEndpoint("local"); got != LocalRPC {
		t.Fatalf("expected %s, got %s", LocalRPC, got)
	}
	if got := ResolveEndpoint("https://custom.rpc:443/"); got != "https://custom.rpc:443" {
		t.Fatalf("unexpected custom endpoint: %s", got)
	}
}

func TestHashFilesDeterminism(t *testing.T) {
	a := HashFiles(map[string]string{"b.gno": "package x", "a.gno": "package x"})
	b := HashFiles(map[string]string{"a.gno": "package x", "b.gno": "package x"})
	if a != b || len(a) != 64 {
		t.Fatalf("expected deterministic 64-char sha256, got %q vs %q", a, b)
	}
}

func TestFetchPackageMockABCI(t *testing.T) {
	files := map[string]string{
		"counter.gno": "package counter\nfunc Inc(cur realm) {}\n",
		"gnomod.toml": "module = \"gno.land/r/demo/counter\"\ngno = \"0.9\"\n",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"node_info": map[string]any{"network": "onyx-1", "version": "v1.0.0-rc.0", "moniker": "mock"},
					"sync_info": map[string]any{"latest_block_height": "1613600"},
				},
			})
		case "/abci_query":
			qPath := strings.Trim(r.URL.Query().Get("path"), `"`)
			rawHex := strings.TrimPrefix(r.URL.Query().Get("data"), "0x")
			decodedBytes, _ := hex.DecodeString(rawHex)
			arg := string(decodedBytes)

			var payload string
			switch qPath {
			case "vm/qfile":
				if arg == "gno.land/r/demo/counter" {
					payload = "counter.gno\ngnomod.toml"
				} else if strings.HasPrefix(arg, "gno.land/r/demo/counter/") {
					name := strings.TrimPrefix(arg, "gno.land/r/demo/counter/")
					payload = files[name]
				}
			case "vm/qfuncs":
				payload = `[{"FuncName":"Inc","Params":[{"Name":"cur","Type":"realm"}]}]`
			case "vm/qrender":
				payload = "# Counter\nValue: 0"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{
					"response": map[string]any{
						"ResponseBase": map[string]any{
							"Error": nil,
							"Data":  base64.StdEncoding.EncodeToString([]byte(payload)),
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pkg, err := NewClient(srv.URL).FetchPackage(context.Background(), "gno.land/r/demo/counter")
	if err != nil {
		t.Fatalf("FetchPackage failed: %v", err)
	}
	if pkg.Network != "onyx-1" || pkg.Height != "1613600" {
		t.Fatalf("unexpected network/height: %+v", pkg)
	}
	if len(pkg.Files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(pkg.Files))
	}
	if len(pkg.Functions) != 1 || pkg.Functions[0].FuncName != "Inc" {
		t.Fatalf("unexpected functions: %+v", pkg.Functions)
	}
	if pkg.Rendered != "# Counter\nValue: 0" {
		t.Fatalf("unexpected render: %q", pkg.Rendered)
	}
}
