package config

import (
	"strings"
	"testing"
)

// clearEnv makes the tests independent of the shell's environment.
func clearEnv(t *testing.T) {
	for _, k := range []string{
		"PROVIDER", "POCKETID_URL", "POCKETID_API_KEY", "POCKETID_API_KEY_FILE", "SECRET_STORE",
		"INFISICAL_URL", "INFISICAL_CLIENT_ID", "INFISICAL_CLIENT_SECRET", "INFISICAL_CLIENT_SECRET_FILE",
		"INFISICAL_PROJECT_ID", "INFISICAL_ENVIRONMENT", "INFISICAL_TAG_IDS", "DOCKER_ENABLED", "CONFIG_PATH",
		"STOP_ACTION", "DEFAULT_GROUPS", "LABEL_PREFIX",
	} {
		t.Setenv(k, "")
	}
}

func TestLoadMinimal(t *testing.T) {
	clearEnv(t)
	t.Setenv("POCKETID_URL", "http://pocketid:1411/")
	t.Setenv("POCKETID_API_KEY", "k")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PocketIDURL != "http://pocketid:1411" || cfg.SecretStore != StoreNone || cfg.StopAction != "disable" || cfg.LabelPrefix != "pocketid" || !cfg.DefaultPKCE {
		t.Errorf("cfg = %+v", cfg)
	}
}

func TestInfisicalImpliedAndRequired(t *testing.T) {
	clearEnv(t)
	t.Setenv("POCKETID_URL", "http://p")
	t.Setenv("POCKETID_API_KEY", "k")
	t.Setenv("INFISICAL_URL", "https://secret")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "INFISICAL_PROJECT_ID is required") {
		t.Fatalf("err = %v", err)
	}
	t.Setenv("INFISICAL_CLIENT_ID", "id")
	t.Setenv("INFISICAL_CLIENT_SECRET", "s")
	t.Setenv("INFISICAL_PROJECT_ID", "p")
	t.Setenv("INFISICAL_ENVIRONMENT", "default")
	t.Setenv("INFISICAL_TAG_IDS", "a, b")
	cfg, err := Load()
	if err != nil || cfg.SecretStore != StoreInfisical || len(cfg.InfisicalTagIDs) != 2 {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
}

func TestInvalid(t *testing.T) {
	clearEnv(t)
	t.Setenv("STOP_ACTION", "delete")
	t.Setenv("PROVIDER", "keycloak")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "STOP_ACTION") || !strings.Contains(err.Error(), "PROVIDER") {
		t.Fatalf("err = %v", err)
	}
}
