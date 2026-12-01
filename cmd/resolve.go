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

// errNotSet means a reference points at a key that has no value
var errNotSet = errors.New("not set")

// resolver turns references into values, loading each project/environment
// from the vault at most once
type resolver struct {
	s      *vault.Session
	ctx    *projectContext
	reason string
	cache  map[string]map[string]string
	warned bool
}

func newResolver(s *vault.Session, ctx *projectContext, reason string) *resolver {
	return &resolver{s: s, ctx: ctx, reason: reason, cache: map[string]map[string]string{}}
}

func (r *resolver) target(ref dotenv.Ref) (*vault.Project, string, error) {
	if ref.Global {
		g, err := r.s.Globals()
		if err != nil {
			return nil, "", err
		}
		return g, vault.GlobalEnv, nil
	}
	env := r.ctx.env
	if ref.Env != "" {
		env = ref.Env
	}
	return r.ctx.p, env, nil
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
	if ref.LegacyEnv && !r.warned {
		warn("cloak://KEY?env=name is deprecated; use cloak://@env:name/KEY")
		r.warned = true
	}
	p, env, err := r.target(ref)
	if err != nil {
		return "", err
	}
	vals, err := r.load(p, env)
	if err != nil {
		return "", err
	}
	v, ok := vals[ref.Key]
	if !ok {
		where := p.Slug + "/" + env
		if p.Global {
			where = "your globals"
		}
		return "", fmt.Errorf("%s is %w in %s", ref.Key, errNotSet, where)
	}
	return v, nil
}

// exists checks a reference (following links) without decrypting values
func (r *resolver) exists(ref dotenv.Ref) (bool, error) {
	p, env, err := r.target(ref)
	if err != nil {
		return false, err
	}
	return r.s.Exists(p, env, ref.Key)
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
			errs = append(errs, fmt.Errorf("%s: %w", m, err))
			return m
		}
		return v
	})
	return out, errors.Join(errs...)
}

// buildEnv returns what `cloak run` injects and `cloak export` writes: the
// secrets declared in .cloak.yaml, resolved for the current environment.
// With all, every value in the current environment is returned instead.
func buildEnv(r *resolver, only []string, all bool) (map[string]string, error) {
	out := map[string]string{}
	if all {
		vals, err := r.load(r.ctx.p, r.ctx.env)
		if err != nil {
			return nil, err
		}
		for k, v := range vals {
			out[k] = v
		}
	} else {
		cfg := r.ctx.cfg
		if cfg == nil {
			return nil, fmt.Errorf("no %s for %s here, so no declared secrets; run this in the project directory (or pass --all where supported)",
				project.FileName, r.ctx.p.Name)
		}
		if cfg.Secrets == nil {
			if files := legacyRefFiles(cfg); len(files) > 0 {
				return nil, fmt.Errorf("%s still uses v0.1 cloak:// references; run `cloak migrate` to declare them in %s",
					strings.Join(files, ", "), project.FileName)
			}
			return nil, fmt.Errorf("%s declares no secrets; add them with `cloak import .env`, `cloak declare KEY` or `cloak migrate`", project.FileName)
		}
		if files := legacyRefFiles(cfg); len(files) > 0 {
			warn("%s still contain cloak:// references, which are no longer read; run `cloak migrate`", strings.Join(files, ", "))
		}
		want := map[string]bool{}
		for _, k := range only {
			want[k] = true
		}
		var missing []string
		var errs []error
		for _, sec := range cfg.Secrets {
			if len(want) > 0 && !want[sec.Name] {
				continue
			}
			ref, err := sec.Ref()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", sec.Name, err))
				continue
			}
			v, err := r.resolve(ref)
			switch {
			case err == nil:
				out[sec.Name] = v
			case errors.Is(err, errNotSet) && sec.Optional:
			case errors.Is(err, errNotSet):
				label := sec.Name
				if sec.From != "" {
					label += " (from " + sec.From + ")"
				}
				missing = append(missing, label)
			default:
				errs = append(errs, fmt.Errorf("%s: %w", sec.Name, err))
			}
		}
		if len(missing) > 0 {
			errs = append(errs, fmt.Errorf("missing required secrets in %s/%s: %s\n   set them with `cloak set KEY`, or mark them optional in %s (`cloak check` for details)",
				r.ctx.p.Slug, r.ctx.env, strings.Join(missing, ", "), project.FileName))
		}
		if err := errors.Join(errs...); err != nil {
			return nil, err
		}
		for k := range want {
			if _, declared := cfg.Secrets.Get(k); !declared {
				return nil, fmt.Errorf("%s is not declared in %s", k, project.FileName)
			}
		}
		return out, nil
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

// legacyRefFiles lists env files that still hold v0.1 cloak:// values
func legacyRefFiles(cfg *project.Config) []string {
	var files []string
	for _, file := range cfg.Files() {
		f, err := readEnvFile(file)
		if err != nil || f == nil {
			continue
		}
		for _, e := range f.Entries() {
			if dotenv.IsRef(e.Value) {
				files = append(files, relPath(cfg, file))
				break
			}
		}
	}
	return files
}

// readEnvFile parses an env file; a missing file returns nil, nil
func readEnvFile(path string) (*dotenv.File, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f, err := dotenv.Parse(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
