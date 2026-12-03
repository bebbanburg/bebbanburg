package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBackendKeepsSemicolonQuery(t *testing.T) {
	got := make(chan string, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.URL.RawQuery
	}))
	defer up.Close()
	for _, tc := range []struct{ upstream, query, want string }{
		{up.URL, "p=x.git;a=summary&b=1", "p=x.git;a=summary&b=1"},
		{up.URL + "/?site=a", "p=x.git;a=blob", "site=a&p=x.git;a=blob"},
		{up.URL, "", ""},
	} {
		h, err := backend(&Config{Upstream: tc.upstream}, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/repo?"+tc.query, nil)
		if tc.query == "" {
			r = httptest.NewRequest("GET", "/repo", nil)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		io.Copy(io.Discard, w.Body)
		if q := <-got; q != tc.want {
			t.Errorf("upstream %s, query %q: backend got %q, want %q", tc.upstream, tc.query, q, tc.want)
		}
	}
}

// A ReadTimeout would cut streaming responses and long uploads.
func TestServerTimeouts(t *testing.T) {
	srv := newServer(http.NotFoundHandler(), nil)
	if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Fatalf("ReadTimeout %v, WriteTimeout %v: both must be 0", srv.ReadTimeout, srv.WriteTimeout)
	}
	if srv.ReadHeaderTimeout == 0 || srv.IdleTimeout == 0 {
		t.Fatal("slow headers and idle connections need a limit")
	}
}
