package logsvc

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

var errCredentials = errors.New("invalid suite client credentials")

type directory struct {
	issuer *url.URL
	http   *http.Client
}

// The submitted cell is not an authorization claim. Query KyIdentity using
// the app's own credentials, which scope the answer to that one app.
func (d directory) allowed(ctx context.Context, id, secret, org, cell string, retire bool) (bool, error) {
	u := d.issuer.JoinPath("api/suite/orgs")
	q := url.Values{"since": {"0"}, "limit": {"500"}}
	var generation string
	for range 1000 {
		u.RawQuery = q.Encode()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return false, err
		}
		r.SetBasicAuth(id, secret)
		resp, err := d.http.Do(r)
		if err != nil {
			return false, err
		}
		var page struct {
			Orgs []struct {
				ID         string `json:"id"`
				HomeRegion string `json:"home_region"`
				Status     string `json:"status"`
				Enabled    bool   `json:"enabled"`
			} `json:"orgs"`
			Next       string `json:"next"`
			Generation string `json:"restore_generation"`
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusUnauthorized {
				return false, errCredentials
			}
			return false, errors.New("org directory unavailable")
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, (4<<20)+1))
		_ = resp.Body.Close()
		if err != nil || len(body) > 4<<20 || json.Unmarshal(body, &page) != nil || page.Orgs == nil {
			return false, errors.New("invalid org directory page")
		}
		if q.Has("cursor") && generation != page.Generation {
			return false, errors.New("org directory changed during read")
		}
		for _, o := range page.Orgs {
			if o.ID == org {
				return o.HomeRegion == cell && (retire || o.Enabled && o.Status == "active"), nil
			}
		}
		if page.Next == "" {
			return false, nil
		}
		if page.Next == q.Get("cursor") || !strings.Contains(page.Next, ".") {
			return false, errors.New("invalid org directory cursor")
		}
		generation = page.Generation
		q.Del("since")
		q.Set("cursor", page.Next)
		if generation != "" {
			q.Set("restore_generation", generation)
		}
	}
	return false, errors.New("org directory exceeded pagination limit")
}
