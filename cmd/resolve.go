package cmd

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/MayR-Labs/cloak-go/internal/dotenv"
	"github.com/MayR-Labs/cloak-go/internal/project"
	"github.com/MayR-Labs/cloak-go/internal/vault"
)

func findConfig() (*project.Config, error) {
	return project.Find(".")
}

// resolver turns cloak:// references into values, loading each
// project/environment from the vault at most once
type resolver struct {
	s      *vault.Session
	ctx    *projectContext
	reason string
	cache  map[string]map[string]string
}

func newResolver(s *vault.Session, ctx *projectContext, reason string) *resolver {
	return &resolver{s: s, ctx: ctx, reason: reason, cache: map[string]map[string]string{}}
}

func (r *resolver) load(p *vault.Project, env string) (map[string]string, error) {
	id := p.ID + "\x00" + env
	if vals, ok := r.cache[id]; ok {
		return vals, nil
	}
	vals, err := r.s.Values(p, env, nil, r.reason)
	if err != nil {
		return nil, err
	}
	r.cache[id] = vals
	return vals, nil
}

func (r *resolver) resolve(ref dotenv.Ref) (string, error) {
	p := r.ctx.p
	if ref.Project != "" {
		var err error
		if p, err = r.s.Project(ref.Project); err != nil {
			return "", fmt.Errorf("%s: %w", ref, err)
		}
	}
	env := r.ctx.env
	if ref.Env != "" {
		env = ref.Env
	}
	vals, err := r.load(p, env)
	if err != nil {
		return "", err
	}
	v, ok := vals[ref.Key]
	if !ok {
		return "", fmt.Errorf("%s is not set in %s/%s (`cloak set %s`)", ref, p.Slug, env, ref.Key)
	}
	return v, nil
}

// resolveText replaces every cloak:// reference in text
func (r *resolver) resolveText(text string) (string, error) {
	var errs []error
	out := dotenv.RefPattern.ReplaceAllStringFunc(text, func(m string) string {
		ref, err := dotenv.ParseRef(m)
		if err != nil {
			errs = append(errs, err)
			return m
		}
		v, err := r.resolve(ref)
		if err != nil {
			errs = append(errs, err)
			return m
		}
		return v
	})
	return out, errors.Join(errs...)
}

// buildEnv returns what `cloak run` injects and `cloak export` writes:
// every value in the project's current environment, plus cloak:// references
// found in the project's env files (which may point at other projects,
// environments or rename keys). Plain values in env files are left to the
// app's own .env loader.
func buildEnv(r *resolver, only []string) (map[string]string, error) {
	out := map[string]string{}
	vals, err := r.load(r.ctx.p, r.ctx.env)
	if err != nil {
		return nil, err
	}
	for k, v := range vals {
		out[k] = v
	}
	var errs []error
	if r.ctx.cfg != nil {
		for _, file := range r.ctx.cfg.Files() {
			data, err := os.ReadFile(file)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			f, err := dotenv.Parse(string(data))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			for _, e := range f.Entries() {
				if !dotenv.IsRef(e.Value) {
					continue
				}
				ref, err := dotenv.ParseRef(e.Value)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %s: %w", file, e.Key, err))
					continue
				}
				v, err := r.resolve(ref)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %s: %w", file, e.Key, err))
					continue
				}
				out[e.Key] = v
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if len(only) > 0 {
		filtered := map[string]string{}
		var missing []string
		for _, k := range only {
			v, ok := out[k]
			if !ok {
				missing = append(missing, k)
				continue
			}
			filtered[k] = v
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("not found in %s/%s: %s", r.ctx.p.Slug, r.ctx.env, strings.Join(missing, ", "))
		}
		out = filtered
	}
	return out, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
