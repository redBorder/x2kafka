package listener

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"x2kafka/pkg/config"
	"x2kafka/pkg/kafka"
	"x2kafka/pkg/stats"
)

const knownUUID = "bd2fe2c3-d0ff-4c27-aef9-122b698239b9"

func restrictedHTTPConfig(name string) config.ListenerConfig {
	return config.ListenerConfig{
		Name:                 name,
		Proto:                "http",
		Mode:                 "json",
		Topic:                "fallback",
		MaxMsgSize:           65536,
		EnrichmentKey:        "sensor_uuid",
		EnrichmentMap:        map[string]map[string]interface{}{knownUUID: {"proxy_uuid": knownUUID, "index_partitions": 5}},
		RejectUnknownSensors: true,
		AllowedTopics:        []string{"rb_flow", "rb_event"},
	}
}

// postHTTP sends one request through the listener and returns the status and what it produced.
func postHTTP(h *HTTPListener, path, body, peer string, headers map[string]string) (int, []*kafka.Message) {
	msgChan := make(chan *kafka.Message, 10)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.RemoteAddr = peer
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.handleRequest(rec, req, msgChan)
	close(msgChan)

	var msgs []*kafka.Message
	for m := range msgChan {
		msgs = append(msgs, m)
	}
	return rec.Code, msgs
}

func rejectedCount(t *testing.T, name string) int64 {
	t.Helper()
	for _, l := range stats.GetStats().Listeners {
		if l.Name == name {
			return l.RejectedCount
		}
	}
	t.Fatalf("listener %s not found in stats", name)
	return 0
}

func TestHTTPAccess(t *testing.T) {
	const peer = "10.0.0.1:40000"
	tests := []struct {
		name, path string
		status     int
	}{
		{"known sensor and allowed topic", "/rbdata/" + knownUUID + "/rb_flow", http.StatusAccepted},
		{"unknown sensor", "/rbdata/00000000-0000-0000-0000-000000000000/rb_flow", http.StatusForbidden},
		{"topic outside the list", "/rbdata/" + knownUUID + "/evil_topic", http.StatusForbidden},
		{"topic without sensor", "/rb_flow", http.StatusForbidden},
		{"sensor without topic", "/rbdata/" + knownUUID, http.StatusForbidden},
		{"root path", "/", http.StatusForbidden},
		{"legacy rb_http2k path", "/rb_http2k", http.StatusForbidden},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := fmt.Sprintf("http-access-%d", i)
			stats.RegisterListener(name, "http")
			// A known UUID in the body must not make up for the one in the URL
			status, msgs := postHTTP(NewHTTPListener(restrictedHTTPConfig(name)), tt.path, `{"sensor_uuid":"`+knownUUID+`"}`, peer, nil)
			if status != tt.status {
				t.Fatalf("expected status %d, got %d", tt.status, status)
			}
			if tt.status == http.StatusForbidden {
				if len(msgs) != 0 {
					t.Errorf("rejected request produced %d messages", len(msgs))
				}
				if n := rejectedCount(t, name); n != 1 {
					t.Errorf("expected rejected_count 1, got %d", n)
				}
				return
			}
			if len(msgs) != 1 || msgs[0].Topic != "rb_flow" {
				t.Errorf("expected one message in rb_flow, got %+v", msgs)
			}
			if n := rejectedCount(t, name); n != 0 {
				t.Errorf("expected rejected_count 0, got %d", n)
			}
		})
	}
}

// Events of sensors behind a proxy carry their own sensor_uuid, unknown to the enrichment_map.
func TestHTTPAccessKeepsProxiedChildSensor(t *testing.T) {
	h := NewHTTPListener(restrictedHTTPConfig("http-child"))
	status, msgs := postHTTP(h, "/rbdata/"+knownUUID+"/rb_flow", `{"sensor_uuid":"child-uuid"}`, "10.0.0.1:40000", nil)
	if status != http.StatusAccepted || len(msgs) != 1 {
		t.Fatalf("expected the event to be accepted, got status %d and %d messages", status, len(msgs))
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(msgs[0].Value, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["sensor_uuid"] != "child-uuid" || doc["proxy_uuid"] != knownUUID {
		t.Errorf("unexpected sensor_uuid / proxy_uuid: %v", doc)
	}
}

func TestHTTPAccessLogOnly(t *testing.T) {
	const name = "http-log-only"
	stats.RegisterListener(name, "http")
	cfg := restrictedHTTPConfig(name)
	cfg.RejectLogOnly = true
	status, msgs := postHTTP(NewHTTPListener(cfg), "/rbdata/unknown/other_topic", `{"a":1}`, "10.0.0.1:40000", nil)
	if status != http.StatusAccepted || len(msgs) != 1 || msgs[0].Topic != "other_topic" {
		t.Fatalf("log only must accept the request, got status %d and %+v", status, msgs)
	}
	if n := rejectedCount(t, name); n != 1 {
		t.Errorf("expected rejected_count 1, got %d", n)
	}
}

func TestHTTPAccessDisabledByDefault(t *testing.T) {
	cfg := restrictedHTTPConfig("http-open")
	cfg.RejectUnknownSensors = false
	cfg.AllowedTopics = nil
	for path, topic := range map[string]string{
		"/rbdata/unknown/any_topic": "any_topic",
		"/any_topic":                "any_topic",
		"/rbdata/unknown":           "fallback",
		"/rb_http2k":                "fallback",
		"/":                         "fallback",
	} {
		status, msgs := postHTTP(NewHTTPListener(cfg), path, `{"a":1}`, "10.0.0.1:40000", nil)
		if status != http.StatusAccepted || len(msgs) != 1 || msgs[0].Topic != topic {
			t.Errorf("%s: expected one message in %s, got status %d and %+v", path, topic, status, msgs)
		}
	}
}

func TestHTTPAccessRejectsEverySensorWithEmptyMap(t *testing.T) {
	cfg := restrictedHTTPConfig("http-empty-map")
	cfg.EnrichmentMap = nil
	if status, _ := postHTTP(NewHTTPListener(cfg), "/rbdata/"+knownUUID+"/rb_flow", `{"a":1}`, "10.0.0.1:40000", nil); status != http.StatusForbidden {
		t.Errorf("expected 403, got %d", status)
	}
}

func TestHTTPAllowedIPsBehindProxy(t *testing.T) {
	cfg := restrictedHTTPConfig("http-proxy")
	cfg.AllowedIPs = []string{"192.168.1.0/24"}
	cfg.TrustedProxies = []string{"127.0.0.1", "10.1.0.0/24"}
	h := NewHTTPListener(cfg)

	tests := []struct {
		name, peer string
		headers    map[string]string
		status     int
	}{
		{"allowed client through local nginx", "127.0.0.1:1", map[string]string{"X-Real-IP": "192.168.1.5"}, http.StatusAccepted},
		{"allowed client through another manager", "10.1.0.7:1", map[string]string{"X-Real-IP": "192.168.1.5"}, http.StatusAccepted},
		{"denied client through local nginx", "127.0.0.1:1", map[string]string{"X-Real-IP": "172.16.0.5"}, http.StatusForbidden},
		{"untrusted peer forging headers", "172.16.0.5:1", map[string]string{"X-Real-IP": "192.168.1.5", "X-Forwarded-For": "192.168.1.5"}, http.StatusForbidden},
		{"forwarded for skips trusted hops", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "192.168.1.5, 10.1.0.7"}, http.StatusAccepted},
		{"forwarded for with a forged first hop", "127.0.0.1:1", map[string]string{"X-Forwarded-For": "192.168.1.5, 172.16.0.5"}, http.StatusForbidden},
		{"proxy without headers", "127.0.0.1:1", nil, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if status, _ := postHTTP(h, "/rbdata/"+knownUUID+"/rb_flow", `{"a":1}`, tt.peer, tt.headers); status != tt.status {
				t.Errorf("expected status %d, got %d", tt.status, status)
			}
		})
	}
}

func TestHTTPAccessLogIsBounded(t *testing.T) {
	a := newHTTPAccess("http-log-bound", restrictedHTTPConfig("http-log-bound"))
	for i := 0; i < rejectLogMaxKeys+50; i++ {
		a.logDenied("unknown sensor", fmt.Sprintf("%d-%s", i, strings.Repeat("x", 500)), "rb_flow", "10.0.0.1")
	}
	if len(a.lastLogged) > rejectLogMaxKeys {
		t.Errorf("remembered %d combinations, expected at most %d", len(a.lastLogged), rejectLogMaxKeys)
	}
}
