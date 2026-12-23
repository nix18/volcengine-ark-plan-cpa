package plugin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"volcengine-ark-plan-cpa/internal/config"
	"volcengine-ark-plan-cpa/internal/volc"
)

const (
	managedAuthPrefix        = "volcengine-ark-plan-key-"
	oauthAuthPrefix          = "volcengine-ark-plan-oauth-"
	managedAuthStagingSuffix = ".reconcile-removing-"
)

func authRecordID(key string) string {
	digest := sha256.Sum256([]byte(key))
	return managedAuthPrefix + hex.EncodeToString(digest[:])
}

func managedAuthRecordID(id string) bool {
	suffix, ok := strings.CutPrefix(strings.TrimSpace(id), managedAuthPrefix)
	return ok && len(suffix) == 64 && isLowerHex(suffix)
}

func isOAuthRecordID(id string) bool {
	return strings.HasPrefix(strings.TrimSpace(id), oauthAuthPrefix)
}

func entryIsOurs(entry pluginapi.HostAuthFileEntry) bool {
	if provider := strings.TrimSpace(entry.Provider); provider != "" && provider != ProviderID {
		return false
	}
	if kind := strings.TrimSpace(entry.Type); kind != "" && kind != ProviderID {
		return false
	}
	return strings.TrimSpace(entry.Provider) == ProviderID ||
		strings.TrimSpace(entry.Type) == ProviderID ||
		managedAuthRecordID(entry.ID) ||
		isOAuthRecordID(entry.ID)
}

// reconcileAuthRecords syncs config-managed api-keys credentials (prefix volcengine-ark-plan-key-)
// while NEVER touching or deleting OAuth-created credentials (volcengine-ark-plan-oauth-* or auth_mode: "oauth").
// It reports whether any OAuth credential exists and extracts a control-plane hint if available.
func (m *Manager) reconcileAuthRecords(ctx context.Context, cfg config.Config) (bool, *controlPlaneHint, error) {
	if m.bridge == nil {
		return false, nil, nil
	}
	if err := m.bridge.WaitAuthSaves(ctx); err != nil {
		return false, nil, err
	}
	entries, err := m.bridge.AuthList(ctx)
	if err != nil {
		return false, nil, fmt.Errorf("list existing auth records: %w", err)
	}
	expected := make(map[string]struct{}, len(cfg.APIKeys))
	keyByID := make(map[string]config.APIKey, len(cfg.APIKeys))
	for _, key := range cfg.APIKeys {
		id := authRecordID(key.Value)
		expected[id] = struct{}{}
		keyByID[id] = key
	}
	if err := m.createMissingAuthRecords(ctx, cfg, entries); err != nil {
		return false, nil, err
	}
	hasOAuth, cpHint, err := m.reconcileManagedAuthState(ctx, cfg, entries, expected, keyByID)
	return hasOAuth, cpHint, err
}

func (m *Manager) createMissingAuthRecords(ctx context.Context, cfg config.Config, entries []pluginapi.HostAuthFileEntry) error {
	existing := make(map[string]struct{}, len(entries)*3)
	labels := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if entryIsOurs(entry) && !entry.RuntimeOnly {
			if id := strings.TrimSpace(entry.ID); managedAuthRecordID(id) {
				existing[id] = struct{}{}
			} else if !isOAuthRecordID(id) {
				if recovered, ok := recoverAPIKeyRecordID(entry.Path); ok {
					existing[recovered] = struct{}{}
				}
			}
		}
		if name := strings.TrimSpace(entry.Name); name != "" {
			existing[name] = struct{}{}
			existing[strings.ToLower(name)] = struct{}{}
		}
		if id := strings.TrimSpace(entry.ID); id != "" {
			existing[id] = struct{}{}
		}
		if label := strings.TrimSpace(entry.Label); label != "" {
			labels[strings.ToLower(label)] = struct{}{}
		}
	}
	for i, key := range cfg.APIKeys {
		id := authRecordID(key.Value)
		if _, ok := existing[id]; ok {
			continue
		}
		if _, ok := existing[id+".json"]; ok {
			continue
		}
		label := uniqueLabel(accountLabel(cfg, key.Value, "", i), labels)
		name := availableAuthName(label, existing)
		record, err := marshalManagedAuthRecord(cfg, id, label, key, nil)
		if err != nil {
			return fmt.Errorf("build auth record")
		}
		if err := m.bridge.AuthSave(ctx, pluginapi.HostAuthSaveRequest{Name: name, JSON: record}); err != nil {
			return err
		}
		existing[id] = struct{}{}
		existing[id+".json"] = struct{}{}
		existing[name] = struct{}{}
		existing[strings.ToLower(name)] = struct{}{}
		labels[strings.ToLower(label)] = struct{}{}
	}
	return nil
}

func marshalManagedAuthRecord(cfg config.Config, id, label string, key config.APIKey, disabled *bool) ([]byte, error) {
	return json.Marshal(storedAuthRecord{
		Type:      ProviderID,
		ID:        id,
		Label:     label,
		AuthMode:  authModeAPIKey,
		APIKey:    key.Value,
		AccessKey: key.AccessKey,
		SecretKey: key.SecretKey,
		Region:    cfg.Region,
		Disabled:  disabled,
	})
}

func (m *Manager) maintainAuthRecords(ctx context.Context, cfg config.Config) error {
	if err := m.bridge.WaitAuthSaves(ctx); err != nil {
		return err
	}
	entries, err := m.bridge.AuthList(ctx)
	if err != nil {
		return err
	}
	if err := m.createMissingAuthRecords(ctx, cfg, entries); err != nil {
		return err
	}
	for _, key := range cfg.APIKeys {
		id := authRecordID(key.Value)
		for _, entry := range entries {
			if strings.TrimSpace(entry.ID) != id || entry.RuntimeOnly || !managedAuthFileMissing(entry.Name, entry.Path) {
				continue
			}
			if err := m.saveManagedAuthRecord(ctx, cfg, id, key, entry.Name, nil); err != nil {
				return err
			}
			_ = m.bridge.Log("info", fmt.Sprintf("volcengine-ark-plan credential %s restored: file deleted while key is still configured", shortAuthID(id)), nil)
			break
		}
	}
	return nil
}

func (m *Manager) saveManagedAuthRecord(ctx context.Context, cfg config.Config, id string, key config.APIKey, name string, disabled *bool) error {
	name = strings.TrimSpace(name)
	if name == "" || !strings.HasSuffix(name, ".json") || filepath.Base(name) != name {
		name = id + ".json"
	}
	index := 0
	for i, entry := range cfg.APIKeys {
		if entry.Value == key.Value {
			index = i
			break
		}
	}
	record, err := marshalManagedAuthRecord(cfg, id, accountLabel(cfg, key.Value, "", index), key, disabled)
	if err != nil {
		return fmt.Errorf("build auth record")
	}
	return m.bridge.AuthSave(ctx, pluginapi.HostAuthSaveRequest{Name: name, JSON: record})
}

func (m *Manager) reconcileManagedAuthState(ctx context.Context, cfg config.Config, entries []pluginapi.HostAuthFileEntry, expected map[string]struct{}, keyByID map[string]config.APIKey) (bool, *controlPlaneHint, error) {
	var (
		deferred int
		hasOAuth bool
		cpHint   *controlPlaneHint
	)
	for _, entry := range entries {
		if !entryIsOurs(entry) || entry.RuntimeOnly {
			continue
		}
		id := strings.TrimSpace(entry.ID)

		// OAuth credentials are user-owned and NEVER reconciled/deleted by api-keys config.
		if isOAuthRecordID(id) {
			hasOAuth = true
			if cpHint == nil && strings.TrimSpace(entry.AuthIndex) != "" {
				if fetched, err := m.bridge.AuthGet(ctx, entry.AuthIndex); err == nil {
					cpHint = extractOAuthHint(fetched.JSON)
				}
			}
			continue
		}
		if id != "" && !managedAuthRecordID(id) {
			// Could be a custom OAuth or user-placed credential file; inspect before ignoring.
			if strings.TrimSpace(entry.AuthIndex) != "" {
				if fetched, err := m.bridge.AuthGet(ctx, entry.AuthIndex); err == nil && isOAuthRawJSON(fetched.JSON) {
					hasOAuth = true
					if cpHint == nil {
						cpHint = extractOAuthHint(fetched.JSON)
					}
					continue
				}
			}
			continue
		}
		if strings.TrimSpace(entry.AuthIndex) == "" {
			if id == "" {
				if recovered, ok := recoverAuthRecordID(entry.Path); ok {
					id = recovered
				}
			}
			if _, configured := expected[id]; id == "" || !configured {
				deferred++
			}
			continue
		}
		fetched, err := m.bridge.AuthGet(ctx, entry.AuthIndex)
		if err != nil {
			keyCfg, configured := keyByID[id]
			if configured && managedAuthFileMissing(entry.Name, entry.Path) {
				if err := m.saveManagedAuthRecord(ctx, cfg, id, keyCfg, entry.Name, nil); err != nil {
					_ = m.bridge.Log("warn", fmt.Sprintf("volcengine-ark-plan credential %s not restored: %v", shortAuthID(id), err), nil)
				}
				continue
			}
			_ = m.bridge.Log("warn", fmt.Sprintf("volcengine-ark-plan credential %s not reconciled: %v", shortAuthID(id), err), nil)
			continue
		}
		if isOAuthRawJSON(fetched.JSON) {
			hasOAuth = true
			if cpHint == nil {
				cpHint = extractOAuthHint(fetched.JSON)
			}
			continue
		}
		if id == "" {
			if derived, ok := authRecordIDFromRaw(fetched.JSON); ok {
				id = derived
			} else {
				continue
			}
		}
		if fetched.AuthIndex != entry.AuthIndex {
			continue
		}
		if name := strings.TrimSpace(fetched.Name); name != "" && name != strings.TrimSpace(entry.Name) {
			continue
		}
		if path := strings.TrimSpace(fetched.Path); path != "" && path != strings.TrimSpace(entry.Path) {
			continue
		}
		rec, managed, err := inspectManagedAuthRecord(id, fetched.JSON)
		if err != nil || !managed {
			continue
		}
		keyCfg, configured := keyByID[id]
		if !configured {
			if err := m.removeManagedAuthRecord(ctx, id, entry.Name, entry.Path); err != nil {
				_ = m.bridge.Log("warn", fmt.Sprintf("volcengine-ark-plan credential %s not removed: %v", shortAuthID(id), err), nil)
				continue
			}
			_ = m.bridge.Log("info", fmt.Sprintf("volcengine-ark-plan credential %s removed: no longer in api-keys", shortAuthID(id)), nil)
			continue
		}
		// Keep optional AK/SK and region synchronized on managed API-key records.
		if rec.AccessKey != keyCfg.AccessKey || rec.SecretKey != keyCfg.SecretKey || rec.Region != cfg.Region {
			_ = m.saveManagedAuthRecord(ctx, cfg, id, keyCfg, entry.Name, rec.Disabled)
		}
	}
	if deferred > 0 {
		_ = m.bridge.Log("info", fmt.Sprintf("volcengine-ark-plan credential reconciliation deferred for %d record(s)", deferred), nil)
	}
	return hasOAuth, cpHint, nil
}

func isOAuthRawJSON(raw []byte) bool {
	var rec storedAuthRecord
	if json.Unmarshal(raw, &rec) != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(rec.AuthMode), authModeOAuth) ||
		isOAuthRecordID(rec.ID) ||
		strings.TrimSpace(rec.RefreshToken) != ""
}

func extractOAuthHint(raw []byte) *controlPlaneHint {
	var rec storedAuthRecord
	if json.Unmarshal(raw, &rec) != nil {
		return nil
	}
	creds := volc.Credentials{
		AccessKeyID:     strings.TrimSpace(rec.STSAK),
		SecretAccessKey: strings.TrimSpace(rec.STSSK),
		SessionToken:    strings.TrimSpace(rec.STSToken),
	}
	if !creds.Valid() {
		return nil
	}
	return &controlPlaneHint{
		creds:   creds,
		edition: strings.TrimSpace(rec.Edition),
		tier:    strings.TrimSpace(rec.Tier),
	}
}

func recoverAPIKeyRecordID(path string) (string, bool) {
	path = strings.TrimSpace(path)
	if !filepath.IsAbs(path) {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	if isOAuthRawJSON(raw) {
		return "", false
	}
	var record struct {
		APIKey string `json:"api_key"`
	}
	if json.Unmarshal(raw, &record) != nil || record.APIKey == "" {
		return "", false
	}
	return authRecordID(record.APIKey), true
}

func recoverAuthRecordID(path string) (string, bool) {
	path = strings.TrimSpace(path)
	if !filepath.IsAbs(path) {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return authRecordIDFromRaw(raw)
}

func authRecordIDFromRaw(raw []byte) (string, bool) {
	if isOAuthRawJSON(raw) {
		return "", false
	}
	var record struct {
		Type   string `json:"type"`
		ID     string `json:"id"`
		APIKey string `json:"api_key"`
	}
	if json.Unmarshal(raw, &record) != nil || record.Type != ProviderID || record.APIKey == "" {
		return "", false
	}
	id := authRecordID(record.APIKey)
	if record.ID != "" && record.ID != id {
		return "", false
	}
	return id, true
}

func inspectManagedAuthRecord(id string, raw []byte) (storedAuthRecord, bool, error) {
	var record storedAuthRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return storedAuthRecord{}, false, err
	}
	if strings.EqualFold(strings.TrimSpace(record.AuthMode), authModeOAuth) || isOAuthRecordID(record.ID) || strings.TrimSpace(record.RefreshToken) != "" {
		return storedAuthRecord{}, false, nil
	}
	digest := sha256.Sum256([]byte(record.APIKey))
	owned := record.Type == ProviderID && record.ID == id && record.APIKey != "" &&
		hex.EncodeToString(digest[:]) == strings.TrimPrefix(id, managedAuthPrefix)
	if !owned {
		return storedAuthRecord{}, false, nil
	}
	return record, true, nil
}

func setAuthRecordDisabled(raw []byte, disabled bool) ([]byte, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	if disabled {
		fields["disabled"] = json.RawMessage("true")
	} else {
		delete(fields, "disabled")
	}
	return json.Marshal(fields)
}

func (m *Manager) removeManagedAuthRecord(ctx context.Context, id, name, path string) error {
	name = strings.TrimSpace(name)
	path = strings.TrimSpace(path)
	if name == "" || path == "" || !filepath.IsAbs(path) || filepath.Base(path) != name {
		return fmt.Errorf("host did not report a usable auth file path")
	}
	if info, err := os.Lstat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect auth file failed")
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("auth file is not a regular file")
	}
	staged, err := stageManagedAuthFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(staged)
	if err != nil {
		return restoreStagedAuthFile(staged, path, "read auth file before removal failed")
	}
	if _, owned, errInspect := inspectManagedAuthRecord(id, raw); errInspect != nil || !owned {
		return restoreStagedAuthFile(staged, path, "auth file is not plugin-managed")
	}
	patched, err := setAuthRecordDisabled(raw, true)
	if err != nil {
		return restoreStagedAuthFile(staged, path, "undecodable credential JSON")
	}
	if err := m.bridge.AuthSave(ctx, pluginapi.HostAuthSaveRequest{Name: name, JSON: patched}); err != nil {
		return restoreStagedAuthFile(staged, path, err.Error())
	}
	if err := os.Remove(staged); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("unlink auth file failed")
	}
	written, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read auth file after disabling failed")
	}
	if _, owned, errInspect := inspectManagedAuthRecord(id, written); errInspect != nil || !owned {
		return fmt.Errorf("auth file changed while removing; left in place")
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("unlink auth file failed")
	}
	return nil
}

func stageManagedAuthFile(path string) (string, error) {
	for attempt := 0; attempt < 8; attempt++ {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return "", fmt.Errorf("stage auth file failed")
		}
		staged := path + managedAuthStagingSuffix + hex.EncodeToString(suffix[:])
		handle, err := os.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return "", fmt.Errorf("stage auth file failed")
		}
		if err := handle.Close(); err != nil {
			_ = os.Remove(staged)
			return "", fmt.Errorf("stage auth file failed")
		}
		if err := os.Rename(path, staged); err != nil {
			_ = os.Remove(staged)
			if errors.Is(err, fs.ErrNotExist) {
				return "", fs.ErrNotExist
			}
			return "", fmt.Errorf("stage auth file failed")
		}
		return staged, nil
	}
	return "", fmt.Errorf("stage auth file failed")
}

func restoreStagedAuthFile(staged, path, cause string) error {
	if err := os.Link(staged, path); err != nil {
		if _, errStat := os.Lstat(path); !errors.Is(errStat, fs.ErrNotExist) {
			return fmt.Errorf("%s; preserved at %s", cause, staged)
		}
		if errRename := os.Rename(staged, path); errRename != nil {
			return fmt.Errorf("%s; preserved at %s", cause, staged)
		}
		return fmt.Errorf("%s", cause)
	}
	if err := os.Remove(staged); err != nil {
		return fmt.Errorf("%s; preserved at %s", cause, staged)
	}
	return fmt.Errorf("%s", cause)
}

func managedAuthFileMissing(name, path string) bool {
	name = strings.TrimSpace(name)
	path = strings.TrimSpace(path)
	if name == "" || !strings.HasSuffix(name, ".json") || filepath.Base(name) != name {
		return false
	}
	if !filepath.IsAbs(path) || filepath.Base(path) != name {
		return false
	}
	_, err := os.Lstat(path)
	return errors.Is(err, fs.ErrNotExist)
}

func shortAuthID(id string) string {
	hash := strings.TrimPrefix(id, managedAuthPrefix)
	if len(hash) > 12 {
		return hash[:12]
	}
	return hash
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
