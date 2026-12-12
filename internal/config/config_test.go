package config

import (
	"strings"
	"testing"
)

func setBaseEnv(t *testing.T) {
	t.Helper()
	t.Setenv("OPENDNS_NS", "ns1.test.")
	t.Setenv("OPENDNS_GLUE", "ns1.test.=192.0.2.1")
	t.Setenv("OPENDNS_ADMIN_TOKEN", "s3cret")
	t.Setenv("OPENDNS_REDIS_ADDR", "")
	t.Setenv("OPENDNS_REDIS_PASSWORD", "")
	t.Setenv("OPENDNS_REDIS_INSECURE", "")
}

func TestRedisWithoutPasswordRefused(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("OPENDNS_REDIS_ADDR", "redis:6379")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "OPENDNS_REDIS_PASSWORD") {
		t.Fatalf("err=%v, want OPENDNS_REDIS_PASSWORD required", err)
	}
}

func TestRedisWithPassword(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("OPENDNS_REDIS_ADDR", "redis:6379")
	t.Setenv("OPENDNS_REDIS_PASSWORD", "pw")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.RedisPassword != "pw" {
		t.Fatalf("RedisPassword=%q", c.RedisPassword)
	}
}

func TestRedisInsecureOptOut(t *testing.T) {
	setBaseEnv(t)
	t.Setenv("OPENDNS_REDIS_ADDR", "redis:6379")
	t.Setenv("OPENDNS_REDIS_INSECURE", "true")
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.RedisInsecure {
		t.Fatalf("RedisInsecure not set")
	}
}

func TestMemoryStoreNeedsNoRedisPassword(t *testing.T) {
	setBaseEnv(t)
	if _, err := Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
}
