package tooling

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const healthcheckUsage = "usage: dingodocs healthcheck [--print] [/path]"

var healthcheckHTTPClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// runHealthcheck is `dingodocs healthcheck [--print] [path]`: the container
// HEALTHCHECK / compose / podman probe that replaced
// `node -e "fetch('http://127.0.0.1:' + PORT + '/api/health')..."` (the
// runtime image has no Node). It GETs http://127.0.0.1:$PORT<path> (default
// /api/health) and fails unless the response is 2xx. --print writes the
// response body to stdout (verify-tanzu.sh shows the real /api/ready JSON,
// as its `node -e ... console.log(t)` probe did).
func runHealthcheck(ctx context.Context, args []string) error {
	path, print := "/api/health", false
	for i, arg := range args {
		switch {
		case arg == "--print":
			print = true
		case strings.HasPrefix(arg, "/") && !strings.HasPrefix(arg, "//") && !strings.ContainsAny(arg, " \t\r\n") && i == len(args)-1:
			path = arg
		default:
			return errors.New(healthcheckUsage)
		}
	}
	port := strings.TrimSpace(os.Getenv("PORT"))
	if port == "" {
		port = "3000"
	} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("healthcheck invalid PORT %q", port)
	}
	var out io.Writer
	if print {
		out = os.Stdout
	}
	return healthcheck(ctx, "http://"+net.JoinHostPort("127.0.0.1", port)+path, out)
}

func healthcheck(ctx context.Context, url string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := healthcheckHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck %s: %w", url, err)
	}
	defer res.Body.Close()
	if out != nil {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		_, _ = out.Write(body)
		if len(body) > 0 && body[len(body)-1] != '\n' {
			_, _ = out.Write([]byte("\n"))
		}
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("healthcheck %s: status %d", url, res.StatusCode)
	}
	return nil
}
