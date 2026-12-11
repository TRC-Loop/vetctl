// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// Directive is one nginx directive, possibly with a block.
type Directive struct {
	Name  string
	Args  []string
	Block []*Directive // nil for simple directives
	File  string
	Line  int
}

// IsBlock reports whether the directive has a block.
func (d *Directive) IsBlock() bool { return d.Block != nil }

// Arg returns argument i or "".
func (d *Directive) Arg(i int) string {
	if i < len(d.Args) {
		return d.Args[i]
	}
	return ""
}

// Where returns "file:line" for messages.
func (d *Directive) Where() string {
	if d.File == "" {
		return fmt.Sprintf("line %d", d.Line)
	}
	return fmt.Sprintf("%s:%d", d.File, d.Line)
}

// find returns the directives named name directly inside block.
func find(block []*Directive, name string) []*Directive {
	var out []*Directive
	for _, d := range block {
		if d.Name == name {
			out = append(out, d)
		}
	}
	return out
}

// first returns the first directive named name in block, or nil.
func first(block []*Directive, name string) *Directive {
	for _, d := range block {
		if d.Name == name {
			return d
		}
	}
	return nil
}

// walk visits every directive depth first.
func walk(block []*Directive, fn func(d *Directive, parents []*Directive)) {
	var rec func(b []*Directive, parents []*Directive)
	rec = func(b []*Directive, parents []*Directive) {
		for _, d := range b {
			fn(d, parents)
			if d.Block != nil {
				rec(d.Block, append(parents[:len(parents):len(parents)], d))
			}
		}
	}
	rec(block, nil)
}

type nginxToken struct {
	text   string
	line   int
	quoted bool
}

// tokenizeNginx splits nginx config text into tokens. Braces and
// semicolons are their own tokens; quoted strings keep their content.
func tokenizeNginx(src string) ([]nginxToken, error) {
	var out []nginxToken
	line := 1
	i := 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '{' || c == '}' || c == ';':
			out = append(out, nginxToken{text: string(c), line: line})
			i++
		case c == '"' || c == '\'':
			q := c
			start := line
			i++
			var b strings.Builder
			for {
				if i >= len(src) {
					return nil, fmt.Errorf("line %d: unterminated quote", start)
				}
				ch := src[i]
				if ch == '\\' && i+1 < len(src) {
					b.WriteByte(src[i+1])
					if src[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if ch == q {
					i++
					break
				}
				if ch == '\n' {
					line++
				}
				b.WriteByte(ch)
				i++
			}
			out = append(out, nginxToken{text: b.String(), line: start, quoted: true})
		default:
			start := i
			for i < len(src) {
				ch := src[i]
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == ';' || ch == '{' || ch == '}' {
					break
				}
				if ch == '\\' && i+1 < len(src) {
					i += 2
					continue
				}
				// "${var}" keeps its braces inside a word.
				if ch == '$' && i+1 < len(src) && src[i+1] == '{' {
					end := strings.IndexByte(src[i:], '}')
					if end > 0 {
						i += end + 1
						continue
					}
				}
				i++
			}
			word := src[start:i]
			out = append(out, nginxToken{text: word, line: line})
			if strings.HasSuffix(word, "_by_lua_block") {
				// Lua code is not nginx syntax: skip it as raw text.
				j := i
				for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n') {
					if src[j] == '\n' {
						line++
					}
					j++
				}
				if j < len(src) && src[j] == '{' {
					end, lines := luaBlockEnd(src, j)
					out = append(out, nginxToken{text: "{", line: line}, nginxToken{text: "}", line: line + lines})
					line += lines
					j = end
				}
				i = j
			}
		}
	}
	return out, nil
}

// luaBlockEnd returns the index after the Lua block starting at src[i]
// ('{') and the number of newlines inside it. Lua strings and comments
// may contain braces.
func luaBlockEnd(src string, i int) (int, int) {
	depth, lines := 0, 0
	for i < len(src) {
		c := src[i]
		switch {
		case c == '\n':
			lines++
		case c == '-' && i+1 < len(src) && src[i+1] == '-':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case c == '"' || c == '\'':
			q := c
			i++
			for i < len(src) && src[i] != q {
				if src[i] == '\\' {
					i++
				} else if src[i] == '\n' {
					lines++
				}
				i++
			}
		case c == '[' && i+1 < len(src) && src[i+1] == '[':
			end := strings.Index(src[i:], "]]")
			if end < 0 {
				return len(src), lines
			}
			lines += strings.Count(src[i:i+end], "\n")
			i += end + 2
			continue
		case c == '{':
			depth++
		case c == '}':
			depth--
			if depth == 0 {
				return i + 1, lines
			}
		}
		i++
	}
	return i, lines
}

// skipRawBlock returns the index just after the block that starts at src
// position pos (which must be "{"), counting braces. Used for *_by_lua_block.
func rawBlockEnd(toks []nginxToken, i int) int {
	depth := 0
	for ; i < len(toks); i++ {
		if toks[i].quoted {
			continue
		}
		switch toks[i].text {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return i
}

// ParseNginx parses one nginx config file.
func ParseNginx(file, src string) ([]*Directive, error) {
	toks, err := tokenizeNginx(src)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	pos := 0
	var parse func(depth int) ([]*Directive, error)
	parse = func(depth int) ([]*Directive, error) {
		block := []*Directive{}
		for pos < len(toks) {
			t := toks[pos]
			if !t.quoted && t.text == "}" {
				if depth == 0 {
					return nil, fmt.Errorf("%s:%d: unexpected }", file, t.line)
				}
				pos++
				return block, nil
			}
			if !t.quoted && (t.text == "{" || t.text == ";") {
				return nil, fmt.Errorf("%s:%d: unexpected %s", file, t.line, t.text)
			}
			d := &Directive{Name: t.text, File: file, Line: t.line}
			pos++
			terminated := false
			for pos < len(toks) {
				a := toks[pos]
				if !a.quoted && a.text == ";" {
					pos++
					terminated = true
					break
				}
				if !a.quoted && a.text == "{" {
					terminated = true
					if strings.HasSuffix(d.Name, "_by_lua_block") {
						pos = rawBlockEnd(toks, pos)
						d.Block = []*Directive{}
						break
					}
					pos++
					inner, err := parse(depth + 1)
					if err != nil {
						return nil, err
					}
					d.Block = inner
					break
				}
				if !a.quoted && a.text == "}" {
					return nil, fmt.Errorf("%s:%d: missing ; after %s", file, a.line, d.Name)
				}
				d.Args = append(d.Args, a.text)
				pos++
			}
			if !terminated {
				return nil, fmt.Errorf("%s:%d: missing ; after %s", file, d.Line, d.Name)
			}
			block = append(block, d)
		}
		if depth > 0 {
			return nil, fmt.Errorf("%s: unexpected end of file, missing }", file)
		}
		return block, nil
	}
	return parse(0)
}

// SplitNginxDump splits `nginx -T` output into files. Each file starts
// with a "# configuration file /path:" line. Order is preserved.
func SplitNginxDump(dump string) (files map[string]string, order []string) {
	files = map[string]string{}
	var cur string
	var b strings.Builder
	flush := func() {
		if cur != "" {
			files[cur] = b.String()
		}
		b.Reset()
	}
	for line := range strings.SplitSeq(dump, "\n") {
		if rest, ok := strings.CutPrefix(line, "# configuration file "); ok && strings.HasSuffix(rest, ":") {
			flush()
			cur = strings.TrimSuffix(rest, ":")
			if _, dup := files[cur]; !dup {
				order = append(order, cur)
			}
			continue
		}
		if cur != "" {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	flush()
	return files, order
}

// NginxConfig is a parsed nginx configuration with includes resolved.
type NginxConfig struct {
	Main   string
	Root   []*Directive
	Errors []string
}

// LoadNginx builds the configuration starting at main, inlining include
// directives by matching their globs against the available files. Relative
// include paths are resolved against the directory of main.
func LoadNginx(files map[string]string, main string) *NginxConfig {
	cfg := &NginxConfig{Main: main}
	prefix := path.Dir(main)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var load func(file string, depth int) []*Directive
	load = func(file string, depth int) []*Directive {
		src, ok := files[file]
		if !ok {
			return nil
		}
		if depth > 16 {
			cfg.Errors = append(cfg.Errors, file+": include depth exceeded")
			return nil
		}
		block, err := ParseNginx(file, src)
		if err != nil {
			cfg.Errors = append(cfg.Errors, err.Error())
			return nil
		}
		return expand(block, func(pattern string) []*Directive {
			if !path.IsAbs(pattern) {
				pattern = path.Join(prefix, pattern)
			}
			var out []*Directive
			for _, n := range names {
				if ok, _ := path.Match(pattern, n); ok {
					out = append(out, load(n, depth+1)...)
				}
			}
			return out
		})
	}
	cfg.Root = load(main, 0)
	return cfg
}

// expand replaces include directives (recursively in blocks) with the
// directives returned by resolve. The include itself is kept so checks can
// see what was included (NPM uses includes as feature markers).
func expand(block []*Directive, resolve func(pattern string) []*Directive) []*Directive {
	out := make([]*Directive, 0, len(block))
	for _, d := range block {
		if d.Name == "include" && len(d.Args) > 0 && d.Block == nil {
			out = append(out, d)
			out = append(out, resolve(d.Args[0])...)
			continue
		}
		if d.Block != nil {
			d.Block = expand(d.Block, resolve)
		}
		out = append(out, d)
	}
	return out
}

// Servers returns all server blocks inside http blocks.
func (c *NginxConfig) Servers() []*Directive {
	var out []*Directive
	for _, h := range find(c.Root, "http") {
		out = append(out, find(h.Block, "server")...)
	}
	return out
}

// HTTP returns the first http block, or nil.
func (c *NginxConfig) HTTP() *Directive {
	return first(c.Root, "http")
}
