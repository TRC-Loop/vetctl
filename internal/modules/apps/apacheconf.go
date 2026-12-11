// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// fileSource reads config files from the host or a container copy.
type fileSource interface {
	Read(p string) ([]byte, error)
	Glob(pattern string) ([]string, error)
}

// mapSource serves files from memory (container copies, tests).
type mapSource map[string][]byte

func (m mapSource) Read(p string) ([]byte, error) {
	if b, ok := m[p]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("%s: not found", p)
}

func (m mapSource) Glob(pattern string) ([]string, error) {
	var out []string
	for p := range m {
		if ok, _ := path.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

// isDir reports whether any file lives below p.
func (m mapSource) isDir(p string) bool {
	p = strings.TrimSuffix(p, "/") + "/"
	for k := range m {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// splitApacheArgs splits a directive line into words, honoring quotes.
func splitApacheArgs(s string) []string {
	var out []string
	var b strings.Builder
	inQuote := byte(0)
	has := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote != 0:
			if c == '\\' && i+1 < len(s) && s[i+1] == inQuote {
				b.WriteByte(inQuote)
				i++
			} else if c == inQuote {
				inQuote = 0
			} else {
				b.WriteByte(c)
			}
		case c == '"' || c == '\'':
			inQuote = c
			has = true
		case c == ' ' || c == '\t':
			if has || b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
				has = false
			}
		default:
			b.WriteByte(c)
		}
	}
	if has || b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// ParseApache parses one Apache config file into directives. Names are
// lower-cased; sections (<Directory>, <VirtualHost>, ...) become blocks.
func ParseApache(file, src string) ([]*Directive, error) {
	root := []*Directive{}
	type frame struct {
		d     *Directive
		block *[]*Directive
	}
	stack := []frame{{block: &root}}
	lines := strings.Split(src, "\n")
	for i := 0; i < len(lines); i++ {
		lineNo := i + 1
		line := strings.TrimSpace(strings.TrimRight(lines[i], "\r"))
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + strings.TrimSpace(lines[i])
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		top := stack[len(stack)-1]
		if strings.HasPrefix(line, "</") {
			name := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(line, "</"), ">"))
			name = strings.TrimSpace(name)
			if len(stack) == 1 || top.d.Name != name {
				return nil, fmt.Errorf("%s:%d: unexpected </%s>", file, lineNo, name)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if strings.HasPrefix(line, "<") {
			inner := strings.TrimSuffix(strings.TrimPrefix(line, "<"), ">")
			words := splitApacheArgs(inner)
			if len(words) == 0 {
				continue
			}
			d := &Directive{Name: strings.ToLower(words[0]), Args: words[1:], Block: []*Directive{}, File: file, Line: lineNo}
			*top.block = append(*top.block, d)
			stack = append(stack, frame{d: d, block: &d.Block})
			continue
		}
		words := splitApacheArgs(line)
		if len(words) == 0 {
			continue
		}
		*top.block = append(*top.block, &Directive{Name: strings.ToLower(words[0]), Args: words[1:], File: file, Line: lineNo})
	}
	if len(stack) > 1 {
		return nil, fmt.Errorf("%s: unclosed <%s>", file, stack[len(stack)-1].d.Name)
	}
	return root, nil
}

// ApacheConfig is a parsed Apache configuration with includes resolved.
type ApacheConfig struct {
	Main       string
	ServerRoot string
	Root       []*Directive
	Errors     []string
}

// LoadApache parses main and inlines Include and IncludeOptional. Relative
// include paths are resolved against ServerRoot (from the config, or
// serverRoot when not set). modules, when non-nil, is the list of loaded
// module names (e.g. "ssl_module") used to evaluate <IfModule>.
func LoadApache(src fileSource, main, serverRoot string, modules map[string]bool) *ApacheConfig {
	cfg := &ApacheConfig{Main: main, ServerRoot: serverRoot}
	var load func(file string, depth int) []*Directive
	resolve := func(pattern string, depth int) []*Directive {
		if !path.IsAbs(pattern) {
			pattern = path.Join(cfg.ServerRoot, pattern)
		}
		var files []string
		if ms, ok := src.(mapSource); ok && !strings.ContainsAny(pattern, "*?[") && ms.isDir(pattern) {
			pattern = strings.TrimSuffix(pattern, "/") + "/*"
		} else if !strings.ContainsAny(pattern, "*?[") {
			if _, err := src.Read(pattern); err != nil {
				pattern = strings.TrimSuffix(pattern, "/") + "/*"
			}
		}
		files, _ = src.Glob(pattern)
		var out []*Directive
		for _, f := range files {
			out = append(out, load(f, depth+1)...)
		}
		return out
	}
	load = func(file string, depth int) []*Directive {
		if depth > 16 {
			cfg.Errors = append(cfg.Errors, file+": include depth exceeded")
			return nil
		}
		b, err := src.Read(file)
		if err != nil {
			if depth == 0 {
				cfg.Errors = append(cfg.Errors, err.Error())
			}
			return nil
		}
		block, err := ParseApache(file, string(b))
		if err != nil {
			cfg.Errors = append(cfg.Errors, err.Error())
			return nil
		}
		var expandBlock func(block []*Directive) []*Directive
		expandBlock = func(block []*Directive) []*Directive {
			out := make([]*Directive, 0, len(block))
			for _, d := range block {
				switch {
				case d.Name == "serverroot" && len(d.Args) > 0:
					cfg.ServerRoot = d.Args[0]
					out = append(out, d)
				case (d.Name == "include" || d.Name == "includeoptional") && len(d.Args) > 0:
					out = append(out, d)
					out = append(out, resolve(d.Args[0], depth)...)
				case d.Name == "ifmodule" && modules != nil && !ifModuleActive(d.Arg(0), modules):
					// skipped: module not loaded
				case d.Block != nil:
					d.Block = expandBlock(d.Block)
					out = append(out, d)
				default:
					out = append(out, d)
				}
			}
			return out
		}
		return expandBlock(block)
	}
	cfg.Root = load(main, 0)
	return cfg
}

// ifModuleActive evaluates an <IfModule> argument against loaded modules.
func ifModuleActive(arg string, modules map[string]bool) bool {
	neg := strings.HasPrefix(arg, "!")
	arg = strings.TrimPrefix(arg, "!")
	name := strings.ToLower(arg)
	if strings.HasPrefix(name, "mod_") && strings.HasSuffix(name, ".c") {
		name = strings.TrimSuffix(strings.TrimPrefix(name, "mod_"), ".c") + "_module"
	}
	return modules[name] != neg
}

// transparent sections do not change scope for global directives.
var transparentSections = map[string]bool{"ifmodule": true, "ifdefine": true, "ifversion": true, "ifdirective": true, "iffile": true, "ifsection": true}

// globals returns top level directives, looking through <IfModule> and
// similar conditional sections.
func (c *ApacheConfig) globals() []*Directive {
	var out []*Directive
	var rec func(b []*Directive)
	rec = func(b []*Directive) {
		for _, d := range b {
			if d.Block != nil && transparentSections[d.Name] {
				rec(d.Block)
				continue
			}
			out = append(out, d)
		}
	}
	rec(c.Root)
	return out
}

// lastValue returns the args of the last directive named name in block
// (looking through conditional sections), or nil.
func lastValue(block []*Directive, name string) []string {
	var v []string
	var rec func(b []*Directive)
	rec = func(b []*Directive) {
		for _, d := range b {
			if d.Name == name {
				v = d.Args
			}
			if d.Block != nil && transparentSections[d.Name] {
				rec(d.Block)
			}
		}
	}
	rec(block)
	return v
}

// vhosts returns all <VirtualHost> sections.
func (c *ApacheConfig) vhosts() []*Directive {
	var out []*Directive
	walk(c.Root, func(d *Directive, _ []*Directive) {
		if d.Name == "virtualhost" {
			out = append(out, d)
		}
	})
	return out
}
