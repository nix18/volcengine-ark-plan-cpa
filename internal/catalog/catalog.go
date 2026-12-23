// Package catalog manages the Volcengine Ark Agent Plan model catalog:
// built-in curated Agent Plan models, dynamic discovery via ListAgentPlanVirtualModelID,
// custom-models merging, and fallback retention.
package catalog

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"volcengine-ark-plan-cpa/internal/config"
	"volcengine-ark-plan-cpa/internal/volc"
)

const (
	AutoModelID      = "ark-code-latest"
	AutoDisplayName  = "Ark Code Auto"
	AutoContextLimit = int64(256000)
	AutoOutputLimit  = int64(32768)
)

// ModelRecord is one routable Volcengine Ark Agent Plan model entry.
type ModelRecord struct {
	PublicID     string // client-facing ID (e.g. "ark-plan/doubao-seed-2.1-pro")
	ShortID      string // upstream wire ID (e.g. "doubao-seed-2.1-pro")
	DisplayName  string
	ContextLimit int64
	OutputLimit  int64
	InputModes   []string
	OutputModes  []string
	Source       string // "live", "builtin", "custom"
}

type builtinSpec struct {
	id           string
	displayName  string
	contextLimit int64
	outputLimit  int64
	inputModes   []string
}

var builtinCatalog = []builtinSpec{
	{id: AutoModelID, displayName: AutoDisplayName, contextLimit: AutoContextLimit, outputLimit: AutoOutputLimit, inputModes: []string{"text", "image"}},
	{id: "doubao-seed-evolving", displayName: "Doubao Seed Evolving", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "doubao-seed-2.1-pro", displayName: "Doubao Seed 2.1 Pro", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "doubao-seed-2.1-lite", displayName: "Doubao Seed 2.1 Lite", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "doubao-seed-2.1-turbo", displayName: "Doubao Seed 2.1 Turbo", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "doubao-seed-2.0-lite", displayName: "Doubao Seed 2.0 Lite", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "doubao-seed-2.0-mini", displayName: "Doubao Seed 2.0 Mini", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "deepseek-v4.1-flash", displayName: "DeepSeek V4.1 Flash", contextLimit: 128000, outputLimit: 32768, inputModes: []string{"text"}},
	{id: "deepseek-v4.1-flash-economy", displayName: "DeepSeek V4.1 Flash Economy", contextLimit: 128000, outputLimit: 32768, inputModes: []string{"text"}},
	{id: "deepseek-v4-flash", displayName: "DeepSeek V4 Flash", contextLimit: 128000, outputLimit: 32768, inputModes: []string{"text"}},
	{id: "deepseek-v4-pro", displayName: "DeepSeek V4 Pro", contextLimit: 128000, outputLimit: 32768, inputModes: []string{"text"}},
	{id: "glm-5.4", displayName: "GLM 5.4", contextLimit: 200000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "glm-5.3", displayName: "GLM 5.3", contextLimit: 200000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "glm-5.3-flash", displayName: "GLM 5.3 Flash", contextLimit: 200000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "glm-latest", displayName: "GLM Latest", contextLimit: 200000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "kimi-k3.1-pro", displayName: "Kimi K3.1 Pro", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "kimi-k3", displayName: "Kimi K3", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "kimi-k2.8-preview", displayName: "Kimi K2.8 Preview", contextLimit: 256000, outputLimit: 32768, inputModes: []string{"text", "image"}},
	{id: "minimax-m4", displayName: "MiniMax M4", contextLimit: 200000, outputLimit: 32768, inputModes: []string{"text"}},
	{id: "minimax-m3", displayName: "MiniMax M3", contextLimit: 200000, outputLimit: 32768, inputModes: []string{"text"}},
}

var builtinByID = func() map[string]builtinSpec {
	m := make(map[string]builtinSpec, len(builtinCatalog))
	for _, spec := range builtinCatalog {
		m[spec.id] = spec
	}
	return m
}()

// Manager owns the Volcengine Ark Agent Plan catalog snapshot.
type Manager struct {
	cfg config.Config

	mu     sync.Mutex
	live   []volc.VirtualModel
	models []ModelRecord
	index  map[string]ModelRecord
	source string // "live" or "builtin"
	warns  []string
}

func New(cfg config.Config) *Manager {
	return &Manager{cfg: cfg}
}

// SeedFrom rebuilds records from prev's snapshot against m's own config.
func (m *Manager) SeedFrom(prev *Manager) {
	if prev == nil {
		return
	}
	prev.mu.Lock()
	live := make([]volc.VirtualModel, len(prev.live))
	copy(live, prev.live)
	hadModels := len(prev.models) > 0
	prev.mu.Unlock()
	if len(live) > 0 {
		m.swapLive(live)
		return
	}
	if hadModels {
		m.SeedBuiltin()
	}
}

// SeedBuiltin populates the snapshot with the curated built-in Agent Plan catalog + custom-models.
func (m *Manager) SeedBuiltin() {
	records := buildBuiltinRecords(m.cfg)
	m.applyRecords(records, nil, "builtin", nil)
}

// Refresh queries ListAgentPlanVirtualModelID when control-plane credentials are available,
// merging ark-code-latest and custom-models. Falls back cleanly to built-in catalog on error
// or when no control-plane credentials exist.
func (m *Manager) Refresh(ctx context.Context, client *volc.Client, creds volc.Credentials, edition, bizInfo string) error {
	if client == nil || !creds.Valid() {
		m.SeedBuiltin()
		return nil
	}
	remote, err := client.FetchVirtualModels(ctx, creds, edition, bizInfo)
	if err != nil {
		m.handleFailure()
		return fmt.Errorf("catalog refresh failed: %w", err)
	}
	if len(remote) == 0 {
		m.handleFailure()
		return fmt.Errorf("catalog refresh failed: ListAgentPlanVirtualModelID returned empty list")
	}
	m.swapLive(remote)
	return nil
}

func (m *Manager) handleFailure() {
	m.mu.Lock()
	hasExisting := len(m.models) > 0
	m.mu.Unlock()
	if hasExisting && m.cfg.Catalog.StaleWhileUnavailable {
		return
	}
	m.SeedBuiltin()
}

func (m *Manager) swapLive(remote []volc.VirtualModel) {
	byID := make(map[string]ModelRecord, len(remote)+len(m.cfg.CustomModels)+1)
	for _, vm := range remote {
		id := strings.TrimSpace(vm.ID)
		if id == "" {
			continue
		}
		spec, hasBuiltin := builtinByID[id]
		display := prettyModelName(id)
		ctxLim := vm.ContextWindow
		outLim := vm.MaxCompletionTokens
		inModes := normalizeModes(vm.InputModalities)
		outModes := normalizeModes(vm.OutputModalities)
		if hasBuiltin {
			display = spec.displayName
			if ctxLim <= 0 {
				ctxLim = spec.contextLimit
			}
			if outLim <= 0 {
				outLim = spec.outputLimit
			}
			if len(inModes) == 0 {
				inModes = append([]string(nil), spec.inputModes...)
			}
		}
		if len(inModes) == 0 {
			inModes = []string{"text"}
		}
		if len(outModes) == 0 {
			outModes = []string{"text"}
		}
		byID[id] = ModelRecord{
			PublicID:     config.PublicID(m.cfg, id),
			ShortID:      id,
			DisplayName:  display,
			ContextLimit: ctxLim,
			OutputLimit:  outLim,
			InputModes:   inModes,
			OutputModes:  outModes,
			Source:       "live",
		}
	}
	if _, ok := byID[AutoModelID]; !ok {
		byID[AutoModelID] = autoRecord(m.cfg)
	}
	mergeCustomModels(m.cfg, byID)
	m.applyRecords(sortRecords(byID), remote, "live", nil)
}

func buildBuiltinRecords(cfg config.Config) []ModelRecord {
	byID := make(map[string]ModelRecord, len(builtinCatalog)+len(cfg.CustomModels))
	for _, spec := range builtinCatalog {
		byID[spec.id] = ModelRecord{
			PublicID:     config.PublicID(cfg, spec.id),
			ShortID:      spec.id,
			DisplayName:  spec.displayName,
			ContextLimit: spec.contextLimit,
			OutputLimit:  spec.outputLimit,
			InputModes:   append([]string(nil), spec.inputModes...),
			OutputModes:  []string{"text"},
			Source:       "builtin",
		}
	}
	mergeCustomModels(cfg, byID)
	return sortRecords(byID)
}

func mergeCustomModels(cfg config.Config, byID map[string]ModelRecord) {
	for _, raw := range cfg.CustomModels {
		id := strings.TrimSpace(raw)
		if cfg.ModelPrefix.Enabled {
			id = strings.TrimPrefix(id, cfg.ModelPrefix.Value+"/")
		}
		if id == "" {
			continue
		}
		if _, exists := byID[id]; exists {
			continue
		}
		if spec, ok := builtinByID[id]; ok {
			byID[id] = ModelRecord{
				PublicID:     config.PublicID(cfg, id),
				ShortID:      id,
				DisplayName:  spec.displayName,
				ContextLimit: spec.contextLimit,
				OutputLimit:  spec.outputLimit,
				InputModes:   append([]string(nil), spec.inputModes...),
				OutputModes:  []string{"text"},
				Source:       "custom",
			}
			continue
		}
		byID[id] = ModelRecord{
			PublicID:    config.PublicID(cfg, id),
			ShortID:     id,
			DisplayName: prettyModelName(id),
			InputModes:  []string{"text"},
			OutputModes: []string{"text"},
			Source:      "custom",
		}
	}
}

func sortRecords(byID map[string]ModelRecord) []ModelRecord {
	out := make([]ModelRecord, 0, len(byID))
	for _, rec := range byID {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ShortID == AutoModelID {
			return true
		}
		if out[j].ShortID == AutoModelID {
			return false
		}
		return out[i].ShortID < out[j].ShortID
	})
	return out
}

func (m *Manager) applyRecords(records []ModelRecord, live []volc.VirtualModel, source string, warns []string) {
	index := make(map[string]ModelRecord, len(records)*2)
	for _, rec := range records {
		index[rec.PublicID] = rec
		if _, ok := index[rec.ShortID]; !ok {
			index[rec.ShortID] = rec
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.live = live
	m.models = records
	m.index = index
	m.source = source
	m.warns = warns
}

func (m *Manager) Models() []ModelRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ModelRecord, len(m.models))
	copy(out, m.models)
	return out
}

func (m *Manager) Source() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.source
}

func (m *Manager) Lookup(id string) (ModelRecord, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.index[strings.TrimSpace(id)]
	return rec, ok
}

func (m *Manager) Warnings() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.warns))
	copy(out, m.warns)
	return out
}

func autoRecord(cfg config.Config) ModelRecord {
	return ModelRecord{
		PublicID:     config.PublicID(cfg, AutoModelID),
		ShortID:      AutoModelID,
		DisplayName:  AutoDisplayName,
		ContextLimit: AutoContextLimit,
		OutputLimit:  AutoOutputLimit,
		InputModes:   []string{"text", "image"},
		OutputModes:  []string{"text"},
		Source:       "builtin",
	}
}

func prettyModelName(short string) string {
	if short == AutoModelID {
		return AutoDisplayName
	}
	parts := strings.FieldsFunc(short, func(r rune) bool { return r == '-' || r == '_' })
	for i, p := range parts {
		if len(p) == 0 {
			continue
		}
		lower := strings.ToLower(p)
		switch lower {
		case "glm", "gpt", "ark", "vl":
			parts[i] = strings.ToUpper(lower)
		case "deepseek":
			parts[i] = "DeepSeek"
		case "minimax":
			parts[i] = "MiniMax"
		default:
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

func normalizeModes(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, m := range in {
		m = strings.ToLower(strings.TrimSpace(m))
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}
