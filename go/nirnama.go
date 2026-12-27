// Package nirnama detects and masks Indonesian personal identifiers in text:
// NIK, NPWP, NITKU and mobile numbers.
//
// Scores are heuristics, not probabilities, and a match does not prove that a
// number was issued.
package nirnama

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Entity is a kind of identifier.
type Entity string

// The identifiers that nirnama detects.
const (
	NIK   Entity = "NIK"
	NPWP  Entity = "NPWP"
	NITKU Entity = "NITKU"
	Phone Entity = "PHONE"
)

const (
	// DefaultMinScore is the threshold used unless WithMinScore is given.
	DefaultMinScore = 0.5
	// MinKeyBytes is the shortest key that MaskHash accepts.
	MinKeyBytes = 16

	contextChars = 48
	negative     = Entity("negative")
	labelled     = ", label nearby"
	contradicted = ", label suggests another number"
)

// ErrWeakKey is returned by MaskHash for a key shorter than MinKeyBytes.
var ErrWeakKey = errors.New("nirnama: the secret key needs at least 16 bytes")

// Finding is one detected identifier. Printing or JSON-encoding it does not
// reveal Value.
type Finding struct {
	Entity Entity  `json:"entity"`
	Start  int     `json:"start"` // byte offset
	End    int     `json:"end"`
	Score  float64 `json:"score"` // heuristic confidence from 0 to 1
	Reason string  `json:"reason"`
	Value  string  `json:"-"`
}

// Format implements fmt.Formatter, so that no verb prints Value.
func (f Finding) Format(state fmt.State, _ rune) {
	fmt.Fprintf(state, "%s[%d:%d] score %.2f (%s)", string(f.Entity), f.Start, f.End, f.Score, f.Reason)
}

// Normalized returns a canonical form that is equal for the same identifier in
// different notations.
func (f Finding) Normalized() string {
	switch f.Entity {
	case Phone:
		if number, ok := NormalizeMobile(f.Value); ok {
			return number
		}
	case NPWP:
		if number, ok := NormalizeNPWP(f.Value); ok {
			return number
		}
	}
	return digits(f.Value)
}

type config struct {
	minScore float64
	entities map[Entity]bool
}

// Option changes how Detect and the Mask functions work.
type Option func(*config)

// WithMinScore drops findings that score lower. Use about 0.3 when a miss costs
// more than a false alarm.
func WithMinScore(score float64) Option { return func(c *config) { c.minScore = score } }

// WithEntities limits the kinds of identifier that are returned.
func WithEntities(entities ...Entity) Option {
	return func(c *config) {
		c.entities = make(map[Entity]bool, len(entities))
		for _, entity := range entities {
			c.entities[entity] = true
		}
	}
}

const (
	sepClass = `[ .\-\x{00a0}\x{2010}-\x{2013}]`
	// RE2 has no lookahead, so the character after a match is consumed instead.
	endClass = `(?:$|[^0-9.,]|[.,](?:$|[^0-9]))`
)

type pattern struct {
	re        *regexp.Regexp
	phone     bool
	formatted bool
}

var (
	patterns = []pattern{
		{re: regexp.MustCompile(`([0-9]{22}|[0-9]{16}|[0-9]{15})` + endClass)},
		{re: regexp.MustCompile(`(` + groupedLayouts() + `)` + endClass)},
		{re: regexp.MustCompile(`(0?[0-9]{2}[. ][0-9]{3}[. ][0-9]{3}[. ][0-9]` +
			`[\-. \x{2010}-\x{2013}][0-9]{3}[. ][0-9]{3})` + endClass), formatted: true},
		{re: regexp.MustCompile(`((?:\(?\+?62\)?` + sepClass + `?(?:\(0\)|0)?|0)?` + sepClass +
			`?8[1-35-9](?:` + sepClass + `?[0-9]){7,10})(?:$|[^0-9.,\-]|[.,\-](?:$|[^0-9]))`), phone: true},
	}
	labels = []struct {
		entity Entity
		re     *regexp.Regexp
	}{
		{NIK, label(wordsNik)}, {NPWP, label(wordsNpwp)}, {NITKU, label(wordsNitku)},
		{Phone, label(wordsPhone)}, {negative, label(wordsNegative)},
	}
	longNumber    = regexp.MustCompile(`[0-9](?:[ .\-]?[0-9]){7,}`)
	trailingLabel = regexp.MustCompile(`^[ \t\r\n]{0,2}[(\[][ \t\r\n]?`)
	regionScore   = map[RegionMatch]float64{
		RegionSubdistrict: 0.75, RegionDistrict: 0.65, RegionProvince: 0.4, RegionUnknown: 0.1,
	}
)

// groupedLayouts spells out one alternative per separator, because RE2 has no
// backreferences to require the same separator throughout.
func groupedLayouts() string {
	var layouts []string
	for _, layout := range []string{
		`[0-9]{4}S[0-9]{4}S[0-9]{4}S[0-9]{4}`, `[0-9]{6}S[0-9]{6}S[0-9]{4}`,
		`[0-9]{2}S[0-9]{2}S[0-9]{2}S[0-9]{6}S[0-9]{4}`,
	} {
		for _, sep := range []string{` `, `\.`, `-`, `\x{00a0}`, `\x{2010}`, `\x{2011}`, `\x{2012}`, `\x{2013}`} {
			layouts = append(layouts, strings.ReplaceAll(layout, "S", sep))
		}
	}
	return strings.Join(layouts, "|")
}

func label(words string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:^|[^A-Za-z])(` + words + `)(?:$|[^A-Za-z])`)
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// eachMatch calls visit with every match that has a valid left boundary.
func (p pattern) eachMatch(text string, visit func(start, end int)) {
	for position := 0; position < len(text); {
		loc := p.re.FindStringSubmatchIndex(text[position:])
		if loc == nil {
			return
		}
		start, end := position+loc[2], position+loc[3]
		bounded := start == 0 || !isDigit(text[start-1])
		if bounded && start > 1 && isDigit(text[start-2]) {
			before := text[start-1]
			bounded = before != '.' && before != ',' && !(p.phone && before == '-')
		}
		if !bounded {
			_, size := utf8.DecodeRuneInString(text[start:])
			position = start + size
			continue
		}
		visit(start, end)
		position = end
	}
}

func isSeparator(r rune) bool {
	return r == ' ' || r == '.' || r == '-' || r == '\u00a0' || (r >= '\u2010' && r <= '\u2013')
}

func candidates(text string) []Finding {
	var found []Finding
	for _, p := range patterns {
		p.eachMatch(text, func(start, end int) {
			value := strings.TrimLeftFunc(text[start:end], isSeparator)
			start = end - len(value)
			if next, _ := utf8.DecodeRuneInString(text[end:]); !p.formatted && unicode.IsLetter(next) {
				return // part of a longer alphanumeric code
			}
			context := contextOf(text, start, end)
			if last, _ := utf8.DecodeLastRuneInString(text[:start]); context == "" && unicode.IsLetter(last) {
				return
			}
			add := func(entity Entity, score float64, reason string) {
				if reason != "" {
					score = math.Round(score*100) / 100
					found = append(found, Finding{entity, start, end, score, reason, value})
				}
			}
			number := digits(value)
			switch {
			case p.phone:
				add(scorePhone(value, context))
			case len(number) == 22:
				add(scoreNITKU(number, context))
			case len(number) == 16 && !p.formatted:
				add(scoreNIK(number, context))
				add(scoreNPWP(number, false, context))
			default:
				add(scoreNPWP(number, p.formatted, context))
			}
		})
	}
	return found
}

// contextOf returns the entity of the nearest label, negative for a label that
// contradicts all of them, or "" if there is none.
func contextOf(text string, start, end int) Entity {
	from := start
	for i := 0; i < contextChars && from > 0; i++ {
		_, size := utf8.DecodeLastRuneInString(text[:from])
		from -= size
	}
	before := text[from:start]
	// A label belongs to the first number that follows it.
	if numbers := longNumber.FindAllStringIndex(before, -1); numbers != nil {
		before = before[numbers[len(numbers)-1][1]:]
	}

	bestEnd, best := -1, Entity("")
	for _, l := range labels {
		for position := 0; ; {
			loc := l.re.FindStringSubmatchIndex(before[position:])
			if loc == nil {
				break
			}
			matchEnd := position + loc[3]
			if matchEnd > bestEnd {
				bestEnd, best = matchEnd, l.entity
			}
			// Step back onto the label's last letter, so that the next search
			// still sees it as the left boundary.
			position = matchEnd - 1
		}
	}
	if best != "" {
		return best
	}
	if opening := trailingLabel.FindString(text[end:]); opening != "" {
		after := text[end+len(opening):]
		if len(after) > contextChars {
			after = after[:contextChars]
		}
		for _, l := range labels {
			if loc := l.re.FindStringSubmatchIndex(after); loc != nil && loc[2] == 0 {
				return l.entity
			}
		}
	}
	return ""
}

func isIDLabel(context Entity) bool {
	return context == NIK || context == NPWP || context == NITKU
}

func scoreNIK(number string, context Entity) (Entity, float64, string) {
	nik, ok := ParseNIK(number)
	if !ok {
		if context == NIK {
			return NIK, 0.55, "label NIK/KTP, but the structure is unusual"
		}
		return NIK, 0, ""
	}
	score := regionScore[nik.RegionMatch]
	reason := "valid birth date, region match: " + string(nik.RegionMatch)
	switch {
	case isIDLabel(context):
		return NIK, math.Max(0.7, math.Min(0.98, score+0.22)), reason + labelled
	case context == negative:
		return NIK, math.Max(0.05, score-0.4), reason + contradicted
	}
	return NIK, score, reason
}

func scoreNPWP(number string, formatted bool, context Entity) (Entity, float64, string) {
	if len(number) == 16 && number[0] != '0' {
		if context == NPWP {
			return NPWP, 0.6, "16 digits with an NPWP label"
		}
		return NPWP, 0, ""
	}
	checksum := NPWPChecksumValid(number)
	note, plain, punctuated, withLabel := "check digit does not match", 0.1, 0.45, 0.7
	if checksum {
		note, plain, punctuated, withLabel = "check digit matches", 0.35, 0.85, 0.95
	}
	score, reason := plain, fmt.Sprintf("%d digits, %s", len(number), note)
	if formatted {
		score, reason = punctuated, "NPWP punctuation, "+note
	}
	switch {
	case isIDLabel(context):
		return NPWP, withLabel, reason + labelled
	case context == negative:
		return NPWP, math.Max(0.05, score-0.3), reason + contradicted
	}
	return NPWP, score, reason
}

func scoreNITKU(number string, context Entity) (Entity, float64, string) {
	if context == NITKU || context == NPWP {
		return NITKU, 0.95, "22 digits, label nearby"
	}
	base := number[:16]
	nik, ok := ParseNIK(base)
	var score float64
	var reason string
	switch {
	case ok && (nik.RegionMatch == RegionSubdistrict || nik.RegionMatch == RegionDistrict):
		score, reason = 0.7, "22 digits starting with a plausible NIK"
	case base[0] == '0' && NPWPChecksumValid(base):
		score, reason = 0.55, "22 digits starting with a plausible NPWP"
	default:
		return NITKU, 0, ""
	}
	if context == negative {
		return NITKU, score - 0.4, reason + contradicted
	}
	return NITKU, score, reason
}

func scorePhone(value string, context Entity) (Entity, float64, string) {
	if _, ok := NormalizeMobile(value); !ok {
		return Phone, 0, ""
	}
	number := digits(value)
	score, reason := 0.2, "mobile number without prefix"
	switch {
	case strings.Contains(value, "+62"):
		score, reason = 0.9, "+62 mobile prefix"
	case strings.HasPrefix(number, "62"):
		score, reason = 0.65, "62 mobile prefix"
	case strings.HasPrefix(number, "0"):
		score, reason = 0.7, "08 mobile prefix"
	}
	switch context {
	case Phone:
		return Phone, math.Max(0.65, math.Min(0.97, score+0.25)), reason + labelled
	case "":
		return Phone, score, reason
	}
	return Phone, math.Max(0.05, score-0.35), reason + contradicted
}

// Detect returns non-overlapping findings, ordered by position.
func Detect(text string, options ...Option) []Finding {
	settings := config{minScore: DefaultMinScore}
	for _, option := range options {
		option(&settings)
	}
	ranked := candidates(text)
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if x, y := utf8.RuneCountInString(a.Value), utf8.RuneCountInString(b.Value); x != y {
			return x > y
		}
		return a.Start < b.Start
	})

	var chosen []Finding // kept sorted by start, so only neighbours can overlap
	for _, f := range ranked {
		if !(f.Score >= settings.minScore) {
			break
		}
		i := sort.Search(len(chosen), func(i int) bool { return chosen[i].Start >= f.Start })
		if (i > 0 && chosen[i-1].End > f.Start) || (i < len(chosen) && chosen[i].Start < f.End) {
			continue
		}
		chosen = append(chosen, Finding{})
		copy(chosen[i+1:], chosen[i:])
		chosen[i] = f
	}
	if settings.entities == nil {
		return chosen
	}
	var wanted []Finding
	for _, f := range chosen {
		if settings.entities[f.Entity] {
			wanted = append(wanted, f)
		}
	}
	return wanted
}

// Replace substitutes every finding with the result of replacer.
func Replace(text string, replacer func(Finding) string, options ...Option) string {
	var output strings.Builder
	position := 0
	for _, f := range Detect(text, options...) {
		output.WriteString(text[position:f.Start])
		output.WriteString(replacer(f))
		position = f.End
	}
	output.WriteString(text[position:])
	return output.String()
}

// Mask replaces every identifier with its label, such as [NIK].
func Mask(text string, options ...Option) string {
	return Replace(text, func(f Finding) string { return "[" + string(f.Entity) + "]" }, options...)
}

// MaskPartial hides all digits but the last four. The result can still count as
// personal data.
func MaskPartial(text string, options ...Option) string {
	return Replace(text, func(f Finding) string {
		hidden := len(digits(f.Value)) - 4
		return strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' && hidden > 0 {
				hidden--
				return '*'
			}
			return r
		}, f.Value)
	}, options...)
}

// MaskHash replaces identifiers with keyed HMAC-SHA256 pseudonyms, equal for the
// same number in any notation. The key must be secret: possible NIKs are few
// enough to brute-force an unkeyed hash.
func MaskHash(text string, key []byte, options ...Option) (string, error) {
	if len(key) < MinKeyBytes {
		return "", ErrWeakKey
	}
	return Replace(text, func(f Finding) string {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(string(f.Entity) + ":" + f.Normalized()))
		return "[" + string(f.Entity) + ":" + hex.EncodeToString(mac.Sum(nil))[:16] + "]"
	}, options...), nil
}
