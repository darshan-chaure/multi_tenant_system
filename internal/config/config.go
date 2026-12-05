// Package config loads settings from environment variables (and an optional .env file).
package config

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Port           string
	DatabaseURL    string
	JWTSecret      string
	AccessTTL      time.Duration
	RefreshTTL     time.Duration
	PermCacheTTL   time.Duration
	DBMaxOpenConns int
	DBMaxIdleConns int
	HashIterations int
	AutoMigrate    bool
	SeedData       bool
}

func Load() (Config, error) {
	loadDotEnv(".env")
	c := Config{
		Port:           str("PORT", "8080"),
		DatabaseURL:    str("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/multi_tenant_system?sslmode=disable"),
		JWTSecret:      os.Getenv("JWT_SECRET"),
		AccessTTL:      duration("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTTL:     duration("REFRESH_TOKEN_TTL", 7*24*time.Hour),
		PermCacheTTL:   duration("PERMISSION_CACHE_TTL", 30*time.Second),
		DBMaxOpenConns: integer("DB_MAX_OPEN_CONNS", 25),
		DBMaxIdleConns: integer("DB_MAX_IDLE_CONNS", 10),
		HashIterations: integer("PASSWORD_HASH_ITERATIONS", 600000),
		AutoMigrate:    boolean("AUTO_MIGRATE", true),
		SeedData:       boolean("SEED_DATA", false),
	}
	if len(c.JWTSecret) < 32 {
		return c, errors.New("JWT_SECRET must be set and at least 32 characters (copy .env.example to .env)")
	}
	return c, nil
}

// loadDotEnv sets variables from a KEY=VALUE file without overriding the real environment.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		if _, exists := os.LookupEnv(strings.TrimSpace(k)); !exists {
			os.Setenv(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
}

func str(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func integer(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func boolean(k string, def bool) bool {
	if v, err := strconv.ParseBool(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

func duration(k string, def time.Duration) time.Duration {
	if v, err := time.ParseDuration(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}
