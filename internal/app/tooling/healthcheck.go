package tooling

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// runHealthcheck is `dingodocs healthcheck [path]`: the container
// HEALTHCHECK / compose / podman probe that replaced
// `node -e "fetch('http://127.0.0.1:' + PORT + '/api/health')..."` (the
// runtime image has no Node). It GETs http://127.0.0.1:$PORT<path> (default
// /api/health) and fails unless the response is 2xx.
func runHealthcheck(ctx context.Context, args []string) error {
	path := "/api/health"
	if len(args) > 0 && strings.HasPrefix(args[0], "/") {
		path = args[0]
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "3000"
	}
	return healthcheck(ctx, "http://"+net.JoinHostPort("127.0.0.1", port)+path)
}

func healthcheck(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck %s: %w", url, err)
	}
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("healthcheck %s: status %d", url, res.StatusCode)
	}
	return nil
}
