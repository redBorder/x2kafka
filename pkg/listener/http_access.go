package listener

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"x2kafka/pkg/config"
	"x2kafka/pkg/security"
	"x2kafka/pkg/stats"
)

const (
	rejectLogInterval = time.Minute
	rejectLogMaxKeys  = 1000
	rejectLogMaxValue = 64
)

// httpAccess decides which requests of an HTTP listener may reach Kafka, looking only at
// the URL path. The sensor_uuid of the events is not checked: a proxy legitimately sends
// events of its child sensors, which are not in the enrichment_map.
type httpAccess struct {
	name           string
	logOnly        bool
	rejectUnknown  bool
	sensors        map[string]map[string]interface{}
	allowedTopics  map[string]bool // nil when every topic is allowed
	trustedProxies []*net.IPNet

	mu         sync.Mutex
	lastLogged map[string]time.Time
}

func newHTTPAccess(name string, cfg config.ListenerConfig) *httpAccess {
	a := &httpAccess{
		name:           name,
		logOnly:        cfg.RejectLogOnly,
		rejectUnknown:  cfg.RejectUnknownSensors,
		sensors:        cfg.EnrichmentMap,
		trustedProxies: security.ParseNets(cfg.TrustedProxies),
		lastLogged:     make(map[string]time.Time),
	}
	if len(cfg.AllowedTopics) > 0 {
		a.allowedTopics = make(map[string]bool, len(cfg.AllowedTopics))
		for _, t := range cfg.AllowedTopics {
			a.allowedTopics[t] = true
		}
	}
	if a.rejectUnknown && len(a.sensors) == 0 {
		log.Printf("[%s] Warning: reject_unknown_sensors is enabled with an empty enrichment_map, no sensor is known", name)
	}
	return a
}

// parseHTTPPath extracts the sensor UUID and the topic of /rbdata/<sensor_uuid>/<topic>,
// /rbdata/<sensor_uuid> or /<topic>. Missing parts are returned empty.
func parseHTTPPath(path string) (sensorUUID string, topic string) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case len(parts) >= 3 && parts[0] == "rbdata":
		return parts[1], parts[2]
	case len(parts) == 2 && parts[0] == "rbdata":
		return parts[1], ""
	case len(parts) == 1 && parts[0] != "rb_http2k":
		return "", parts[0]
	}
	return "", ""
}

// allow reports whether the request may be processed. Denied requests are counted and
// logged; in log only mode they are let through afterwards.
func (a *httpAccess) allow(sensorUUID, topic, clientIP string) bool {
	reason := a.denyReason(sensorUUID, topic)
	if reason == "" {
		return true
	}
	stats.IncListenerRejected(a.name)
	a.logDenied(reason, sensorUUID, topic, clientIP)
	return a.logOnly
}

func (a *httpAccess) denyReason(sensorUUID, topic string) string {
	if a.rejectUnknown {
		if _, known := a.sensors[sensorUUID]; sensorUUID == "" || !known {
			return "unknown sensor"
		}
	}
	if a.allowedTopics != nil && !a.allowedTopics[topic] {
		return "topic not allowed"
	}
	return ""
}

// logDenied logs each reason, sensor and topic once per interval. The values come from the
// client, so both their length and the number of remembered combinations are bounded.
func (a *httpAccess) logDenied(reason, sensorUUID, topic, clientIP string) {
	sensorUUID, topic = truncate(sensorUUID), truncate(topic)
	key := fmt.Sprintf("%s|%q|%q", reason, sensorUUID, topic)
	now := time.Now()

	a.mu.Lock()
	last, seen := a.lastLogged[key]
	if seen && now.Sub(last) < rejectLogInterval {
		a.mu.Unlock()
		return
	}
	if !seen && len(a.lastLogged) >= rejectLogMaxKeys {
		for k, t := range a.lastLogged {
			if now.Sub(t) >= rejectLogInterval {
				delete(a.lastLogged, k)
			}
		}
		if len(a.lastLogged) >= rejectLogMaxKeys {
			a.mu.Unlock()
			return
		}
	}
	a.lastLogged[key] = now
	a.mu.Unlock()

	action := "Rejected"
	if a.logOnly {
		action = "Would reject (log only)"
	}
	log.Printf("[%s] %s request from %s: %s (sensor_uuid: %q, topic: %q)", a.name, action, clientIP, reason, sensorUUID, topic)
}

func truncate(s string) string {
	if len(s) > rejectLogMaxValue {
		return s[:rejectLogMaxValue]
	}
	return s
}

// clientIP returns the address of the client. X-Real-IP and X-Forwarded-For are only
// honoured when the request comes from one of the trusted proxies.
func (a *httpAccess) clientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	if !a.isTrustedProxy(net.ParseIP(peer)) {
		return peer
	}
	if _, ip := parseCanonicalIP(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	// The rightmost hop that is not a proxy of ours; the ones on its left can be forged.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		parsed, ip := parseCanonicalIP(hops[i])
		if parsed == nil {
			break
		}
		if !a.isTrustedProxy(parsed) {
			return ip
		}
	}
	return peer
}

func (a *httpAccess) isTrustedProxy(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range a.trustedProxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
