// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Lecteur d'un sous-ensemble de TOML, celui dont un fichier de configuration a besoin : des tables [nom], des
// tableaux de tables [[nom]], des clés nues, des chaînes entre guillemets doubles ou simples, des entiers, des
// décimaux, des booléens, des tableaux (sur plusieurs lignes si l'on veut) et des tables en ligne { clé = valeur }.
// Les dates, les chaînes sur plusieurs lignes et les clés pointées n'en font pas partie : les écrire est une erreur
// signalée, pas une valeur mal lue.

type table map[string]any

type syntaxError struct {
	line int
	msg  string
}

func (e *syntaxError) Error() string { return fmt.Sprintf("line %d: %s", e.line, e.msg) }

// scanOutside parcourt s hors des chaînes et appelle fn pour chaque octet rencontré ; fn renvoie faux pour arrêter.
// Elle renvoie la position d'arrêt, ou −1 si la fin est atteinte.
func scanOutside(s string, fn func(c byte) bool) int {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote == '"' && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		default:
			if !fn(c) {
				return i
			}
		}
	}
	return -1
}

func stripComment(s string) string {
	if i := scanOutside(s, func(c byte) bool { return c != '#' }); i >= 0 {
		return s[:i]
	}
	return s
}

// depth compte les crochets et accolades restés ouverts hors des chaînes.
func depth(s string) int {
	d := 0
	scanOutside(s, func(c byte) bool {
		switch c {
		case '[', '{':
			d++
		case ']', '}':
			d--
		}
		return true
	})
	return d
}

func validKey(k string) bool {
	if k == "" {
		return false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func parseTOML(src string) (table, error) {
	root := table{}
	cur := root
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		no := i + 1
		fail := func(format string, a ...any) (table, error) { return nil, &syntaxError{no, fmt.Sprintf(format, a...)} }
		line := strings.TrimSpace(stripComment(lines[i]))
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "[["):
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "[["), "]]"))
			if !strings.HasSuffix(line, "]]") || !validKey(name) {
				return fail("invalid table array header %q", line)
			}
			list, ok := root[name].([]table)
			if _, taken := root[name]; taken && !ok {
				return fail("%q is already defined as something else", name)
			}
			cur = table{}
			root[name] = append(list, cur)
			continue
		case strings.HasPrefix(line, "["):
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "["), "]"))
			if !strings.HasSuffix(line, "]") || !validKey(name) {
				return fail("invalid table header %q (dotted names are not supported)", line)
			}
			if _, taken := root[name]; taken {
				return fail("table [%s] is defined twice", name)
			}
			cur = table{}
			root[name] = cur
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return fail("expected \"key = value\", got %q", line)
		}
		key, rest := strings.TrimSpace(line[:eq]), strings.TrimSpace(line[eq+1:])
		if !validKey(key) {
			return fail("invalid key %q (dotted and quoted keys are not supported)", key)
		}
		// Un tableau peut s'étendre sur plusieurs lignes : on les réunit tant qu'un crochet reste ouvert.
		for depth(rest) > 0 && i+1 < len(lines) {
			i++
			rest += " " + strings.TrimSpace(stripComment(lines[i]))
		}
		v, tail, err := parseValue(rest)
		if err != nil {
			return fail("%s: %v", key, err)
		}
		if strings.TrimSpace(tail) != "" {
			return fail("%s: unexpected %q after the value", key, strings.TrimSpace(tail))
		}
		if _, dup := cur[key]; dup {
			return fail("key %q is set twice", key)
		}
		cur[key] = v
	}
	return root, nil
}

// parseValue lit une valeur au début de s et renvoie ce qui la suit.
func parseValue(s string) (any, string, error) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return nil, "", fmt.Errorf("missing value")
	}
	switch s[0] {
	case '"':
		if strings.HasPrefix(s, `"""`) {
			return nil, "", fmt.Errorf("multi-line strings are not supported")
		}
		return parseString(s[1:])
	case '\'':
		if strings.HasPrefix(s, `'''`) {
			return nil, "", fmt.Errorf("multi-line strings are not supported")
		}
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return nil, "", fmt.Errorf("unterminated string")
		}
		return s[1 : 1+end], s[2+end:], nil
	case '[':
		list := []any{}
		rest := s[1:]
		for {
			rest = strings.TrimLeft(rest, " \t")
			if strings.HasPrefix(rest, "]") {
				return list, rest[1:], nil
			}
			v, tail, err := parseValue(rest)
			if err != nil {
				return nil, "", err
			}
			list = append(list, v)
			rest = strings.TrimLeft(tail, " \t")
			switch {
			case strings.HasPrefix(rest, ","):
				rest = rest[1:]
			case strings.HasPrefix(rest, "]"):
			default:
				return nil, "", fmt.Errorf("expected \",\" or \"]\" in array")
			}
		}
	case '{':
		t := table{}
		rest := strings.TrimLeft(s[1:], " \t")
		if strings.HasPrefix(rest, "}") {
			return t, rest[1:], nil
		}
		for {
			eq := strings.IndexByte(rest, '=')
			if eq < 0 {
				return nil, "", fmt.Errorf("expected \"key = value\" in inline table")
			}
			key := strings.TrimSpace(rest[:eq])
			if !validKey(key) {
				return nil, "", fmt.Errorf("invalid key %q in inline table", key)
			}
			v, tail, err := parseValue(rest[eq+1:])
			if err != nil {
				return nil, "", err
			}
			if _, dup := t[key]; dup {
				return nil, "", fmt.Errorf("key %q is set twice", key)
			}
			t[key] = v
			rest = strings.TrimLeft(tail, " \t")
			switch {
			case strings.HasPrefix(rest, ","):
				rest = strings.TrimLeft(rest[1:], " \t")
			case strings.HasPrefix(rest, "}"):
				return t, rest[1:], nil
			default:
				return nil, "", fmt.Errorf("expected \",\" or \"}\" in inline table")
			}
		}
	}
	end := strings.IndexAny(s, ",]} \t")
	if end < 0 {
		end = len(s)
	}
	word, rest := s[:end], s[end:]
	switch word {
	case "true":
		return true, rest, nil
	case "false":
		return false, rest, nil
	}
	num := strings.ReplaceAll(word, "_", "")
	if n, err := strconv.ParseInt(num, 10, 64); err == nil {
		return n, rest, nil
	}
	if f, err := strconv.ParseFloat(num, 64); err == nil && !strings.ContainsAny(num, "xXpPiInN") {
		return f, rest, nil
	}
	return nil, "", fmt.Errorf("cannot read %q (text must be quoted)", word)
}

// parseString lit une chaîne à guillemets doubles, le premier guillemet étant déjà passé.
func parseString(s string) (any, string, error) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			return b.String(), s[i+1:], nil
		case '\\':
			i++
			if i >= len(s) {
				return nil, "", fmt.Errorf("unterminated string")
			}
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '"', '\\':
				b.WriteByte(s[i])
			case 'u':
				if i+4 >= len(s) {
					return nil, "", fmt.Errorf("incomplete \\u escape")
				}
				n, err := strconv.ParseUint(s[i+1:i+5], 16, 32)
				if err != nil || !utf8.ValidRune(rune(n)) {
					return nil, "", fmt.Errorf("invalid \\u escape")
				}
				b.WriteRune(rune(n))
				i += 4
			default:
				return nil, "", fmt.Errorf("unknown escape \\%c", s[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return nil, "", fmt.Errorf("unterminated string")
}
