// Package nirnama detects and masks Indonesian personal identifiers in text,
// such as NIK, KK, NPWP, NIP, BPJS, phone and email.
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
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Entity is a kind of identifier.
type Entity string

// The identifiers that nirnama detects.
const (
	NIK         Entity = "NIK"
	KK          Entity = "KK"
	NPWP        Entity = "NPWP"
	NITKU       Entity = "NITKU"
	NIP         Entity = "NIP"
	NISN        Entity = "NISN"
	BPJS        Entity = "BPJS"
	Passport    Entity = "PASSPORT"
	Phone       Entity = "PHONE"
	Email       Entity = "EMAIL"
	Card        Entity = "CARD"
	BankAccount Entity = "BANK_ACCOUNT"
	// IP is reported only when WithEntities asks for it, because IP addresses
	// fill most server logs.
	IP Entity = "IP"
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
	case Email:
		return strings.ToLower(f.Value)
	case Passport:
		return strings.ToUpper(f.Value)
	case IP:
		return f.Value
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

// WithEntities selects the kinds of identifier that are returned. The default is
// all of them except IP.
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
	endClass     = `(?:$|[^0-9.,]|[.,](?:$|[^0-9]))`
	endDashClass = `(?:$|[^0-9.,\-]|[.,\-](?:$|[^0-9]))`
)

type kind int

const (
	kindNumber kind = iota
	kindFormattedNPWP
	kindPhone
	kindBank
	kindPassport
	kindEmail
	kindIP
)

type pattern struct {
	kind kind
	re   *regexp.Regexp
}

var (
	patterns = []pattern{
		{kindNumber, regexp.MustCompile(`([0-9]{22}|[0-9]{18}|[0-9]{15,16}|[0-9]{13}|[0-9]{10,11})` + endClass)},
		{kindNumber, regexp.MustCompile(`(` + groupedLayouts() + `)` + endClass)},
		{kindFormattedNPWP, regexp.MustCompile(`(0?[0-9]{2}[. ][0-9]{3}[. ][0-9]{3}[. ][0-9]` +
			`[\-. \x{2010}-\x{2013}][0-9]{3}[. ][0-9]{3})` + endClass)},
		{kindPhone, regexp.MustCompile(`((?:\(?\+?62\)?` + sepClass + `?(?:\(0\)|0)?|0)?` + sepClass +
			`?8[1-35-9](?:` + sepClass + `?[0-9]){7,10})` + endDashClass)},
		{kindBank, regexp.MustCompile(`([0-9](?:-?[0-9]){9,15})` + endDashClass)},
		{kindPassport, regexp.MustCompile(`([A-Za-z]{1,2}[0-9]{6,7})(?:$|[^0-9A-Za-z])`)},
		{kindEmail, regexp.MustCompile(`([A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.){1,8}[A-Za-z]{2,24})` +
			`(?:$|[^A-Za-z0-9])`)},
		{kindIP, regexp.MustCompile(`((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?:$|[^0-9A-Za-z.]|\.(?:$|[^0-9]))`)},
	}
	labels        = compileLabels()
	imageName     = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|svg|webp)$`)
	amount        = regexp.MustCompile(`(?i)(?:Rp|IDR)\.?[ \x{00a0}]?$`)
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
		`[0-9]{2}S[0-9]{2}S[0-9]{2}S[0-9]{6}S[0-9]{4}`, `[0-9]{8}S[0-9]{6}S[0-9]S[0-9]{3}`,
	} {
		for _, sep := range []string{` `, `\.`, `-`, `\x{00a0}`, `\x{2010}`, `\x{2011}`, `\x{2012}`, `\x{2013}`} {
			layouts = append(layouts, strings.ReplaceAll(layout, "S", sep))
		}
	}
	return strings.Join(layouts, "|")
}

type label struct {
	entity Entity
	re     *regexp.Regexp
}

func compileLabels() []label {
	compiled := make([]label, 0, len(labelWords))
	for _, l := range labelWords {
		re := regexp.MustCompile(`(?i)(?:^|[^A-Za-z])(` + l.words + `)(?:$|[^A-Za-z])`)
		compiled = append(compiled, label{l.entity, re})
	}
	return compiled
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func isAlnum(b byte) bool {
	return isDigit(b) || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// startsAt reports whether a match may begin at start, given what precedes it.
func (k kind) startsAt(text string, start int) bool {
	if start == 0 {
		return true
	}
	before := text[start-1]
	switch k {
	case kindPassport:
		return !isAlnum(before)
	case kindEmail:
		return !isAlnum(before) && !strings.ContainsRune("._%+-", rune(before))
	case kindIP:
		return !isAlnum(before) && before != '.'
	}
	if isDigit(before) {
		return false
	}
	joined := before == '.' || before == ',' || (before == '-' && (k == kindPhone || k == kindBank))
	return !joined || start == 1 || !isDigit(text[start-2])
}

// eachMatch calls visit with every match that has a valid left boundary.
func (p pattern) eachMatch(text string, visit func(start, end int)) {
	for position := 0; position < len(text); {
		loc := p.re.FindStringSubmatchIndex(text[position:])
		if loc == nil {
			return
		}
		start, end := position+loc[2], position+loc[3]
		if !p.kind.startsAt(text, start) {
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

type score struct {
	entity Entity
	value  float64
	reason string
}

func candidates(text string) []Finding {
	var found []Finding
	for _, p := range patterns {
		p.eachMatch(text, func(start, end int) {
			value := strings.TrimLeftFunc(text[start:end], isSeparator)
			if p.kind == kindEmail || p.kind == kindPassport || p.kind == kindIP {
				value = text[start:end]
			}
			start = end - len(value)
			for _, s := range p.kind.scores(text, start, end) {
				if s.reason != "" {
					rounded := math.Round(s.value*100) / 100
					found = append(found, Finding{s.entity, start, end, rounded, s.reason, value})
				}
			}
		})
	}
	return found
}

// scores rates the match text[start:end]. Entries without a reason are ignored.
func (k kind) scores(text string, start, end int) []score {
	value := text[start:end]
	switch k {
	case kindPassport:
		if contextOf(text, start, end) == Passport {
			return []score{{Passport, 0.9, "passport format with a label"}}
		}
		return nil
	case kindEmail:
		if strings.HasPrefix(value, "git@") || imageName.MatchString(value) {
			return nil // SSH remotes (git@github.com) and image names (logo@2x.png)
		}
		return []score{{Email, 0.95, "email address"}}
	case kindIP:
		return []score{scoreIP(value)}
	}

	if next, _ := utf8.DecodeRuneInString(text[end:]); k != kindFormattedNPWP && unicode.IsLetter(next) {
		return nil // part of a longer alphanumeric code
	}
	context := contextOf(text, start, end)
	if last, _ := utf8.DecodeLastRuneInString(text[:start]); context == "" && unicode.IsLetter(last) {
		return nil
	}
	number := digits(value)
	switch k {
	case kindPhone:
		return []score{scorePhone(value, context)}
	case kindBank:
		from := start - 6
		if from < 0 {
			from = 0
		}
		if context != BankAccount || amount.MatchString(text[from:start]) {
			return nil
		}
		return []score{{BankAccount, 0.8, "10-16 digits with a bank label"}}
	case kindFormattedNPWP:
		return []score{scoreNPWP(number, true, context)}
	}
	switch len(number) {
	case 22:
		return []score{scoreNITKU(number, context)}
	case 18:
		return []score{scoreNIP(number, context)}
	case 16:
		return []score{
			scoreNIK(number, context), scoreNPWP(number, false, context), scoreCard(number, context),
		}
	case 15:
		return []score{scoreNPWP(number, false, context), scoreCard(number, context)}
	}
	return []score{scoreLabelled(number, context)}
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

func isMoneyLabel(context Entity) bool { return context == Card || context == BankAccount }

// contradicts reports whether the label says that a number is not an ID number.
func contradicts(context Entity) bool { return context == negative || isMoneyLabel(context) }

func scoreNIK(number string, context Entity) score {
	nik, ok := ParseNIK(number)
	if context == KK {
		// Same layout as a NIK, with the registration date and without the +40 rule.
		if !ok || nik.Female {
			return score{KK, 0.55, "label KK, but the structure is unusual"}
		}
		points := math.Max(0.7, math.Min(0.98, regionScore[nik.RegionMatch]+0.22))
		return score{KK, points, "valid date, region match: " + string(nik.RegionMatch) + labelled}
	}
	if !ok {
		if context == NIK {
			return score{NIK, 0.55, "label NIK/KTP, but the structure is unusual"}
		}
		return score{}
	}
	points := regionScore[nik.RegionMatch]
	reason := "valid birth date, region match: " + string(nik.RegionMatch)
	switch {
	case isIDLabel(context):
		return score{NIK, math.Max(0.7, math.Min(0.98, points+0.22)), reason + labelled}
	case contradicts(context):
		return score{NIK, math.Max(0.05, points-0.4), reason + contradicted}
	}
	return score{NIK, points, reason}
}

func scoreNPWP(number string, formatted bool, context Entity) score {
	if len(number) == 16 && number[0] != '0' {
		if context == NPWP {
			return score{NPWP, 0.6, "16 digits with an NPWP label"}
		}
		return score{}
	}
	checksum := NPWPChecksumValid(number)
	note, plain, punctuated, withLabel := "check digit does not match", 0.1, 0.45, 0.7
	if checksum {
		note, plain, punctuated, withLabel = "check digit matches", 0.35, 0.85, 0.95
	}
	points, reason := plain, fmt.Sprintf("%d digits, %s", len(number), note)
	if formatted {
		points, reason = punctuated, "NPWP punctuation, "+note
	}
	switch {
	case isIDLabel(context):
		return score{NPWP, withLabel, reason + labelled}
	case contradicts(context):
		return score{NPWP, math.Max(0.05, points-0.3), reason + contradicted}
	}
	return score{NPWP, points, reason}
}

func scoreNITKU(number string, context Entity) score {
	if context == NITKU || context == NPWP {
		return score{NITKU, 0.95, "22 digits, label nearby"}
	}
	base := number[:16]
	nik, ok := ParseNIK(base)
	var points float64
	var reason string
	switch {
	case ok && (nik.RegionMatch == RegionSubdistrict || nik.RegionMatch == RegionDistrict):
		points, reason = 0.7, "22 digits starting with a plausible NIK"
	case base[0] == '0' && NPWPChecksumValid(base):
		points, reason = 0.55, "22 digits starting with a plausible NPWP"
	default:
		return score{}
	}
	if contradicts(context) {
		return score{NITKU, points - 0.4, reason + contradicted}
	}
	return score{NITKU, points, reason}
}

func scorePhone(value string, context Entity) score {
	if _, ok := NormalizeMobile(value); !ok {
		return score{}
	}
	number := digits(value)
	points, reason := 0.2, "mobile number without prefix"
	switch {
	case strings.Contains(value, "+62"):
		points, reason = 0.9, "+62 mobile prefix"
	case strings.HasPrefix(number, "62"):
		points, reason = 0.65, "62 mobile prefix"
	case strings.HasPrefix(number, "0"):
		points, reason = 0.7, "08 mobile prefix"
	}
	switch {
	case context == Phone:
		return score{Phone, math.Max(0.65, math.Min(0.97, points+0.25)), reason + labelled}
	case contradicts(context) || isIDLabel(context):
		return score{Phone, math.Max(0.05, points-0.35), reason + contradicted}
	}
	return score{Phone, points, reason}
}

func plausibleNIP(number string) bool {
	birthYear := twoDigits(number)*100 + twoDigits(number[2:])
	age := twoDigits(number[8:])*100 + twoDigits(number[10:]) - birthYear
	birthMonth, day, month := twoDigits(number[4:]), twoDigits(number[6:]), twoDigits(number[12:])
	born := time.Date(birthYear, time.Month(birthMonth), day, 0, 0, 0, 0, time.UTC)
	return birthYear >= 1930 && born.Day() == day && int(born.Month()) == birthMonth &&
		age >= 15 && age <= 65 &&
		// PPPK numbers have 21, 22... in place of the month.
		((month >= 1 && month <= 12) || (month >= 21 && month <= 29)) &&
		(number[14] == '1' || number[14] == '2') && number[15:] != "000"
}

func scoreNIP(number string, context Entity) score {
	const reason = "valid birth and appointment dates"
	switch {
	case !plausibleNIP(number) && context == NIP:
		return score{NIP, 0.6, "18 digits with a NIP label"}
	case !plausibleNIP(number):
		return score{}
	case context == NIP:
		return score{NIP, 0.97, reason + labelled}
	case contradicts(context):
		return score{NIP, 0.4, reason + contradicted}
	}
	return score{NIP, 0.8, reason}
}

func scoreCard(number string, context Entity) score {
	two := twoDigits(number)
	prefix := two*100 + twoDigits(number[2:])
	network := two == 34 || two == 37
	if len(number) == 16 {
		network = number[0] == '4' || (two >= 51 && two <= 55) || (prefix >= 2221 && prefix <= 2720) ||
			(prefix >= 3528 && prefix <= 3589) || two == 62
	}
	switch {
	case !luhnValid(number) || !(network || context == Card):
		if context == Card && len(number) == 16 {
			return score{Card, 0.55, "16 digits with a card label"}
		}
		return score{}
	case isMoneyLabel(context):
		return score{Card, 0.97, "card checksum matches, label nearby"}
	case context != "":
		return score{Card, 0.3, "card checksum matches" + contradicted}
	}
	return score{Card, 0.6, "card network and checksum match"}
}

// scoreLabelled rates numbers that have no recognizable structure and so need a
// label.
func scoreLabelled(number string, context Entity) score {
	switch {
	case context == BPJS && (len(number) == 11 || len(number) == 13):
		return score{BPJS, 0.85, fmt.Sprintf("%d digits with a BPJS label", len(number))}
	case context == NISN && len(number) == 10:
		return score{NISN, 0.85, "10 digits with a NISN label"}
	}
	return score{}
}

func scoreIP(value string) score {
	address, err := netip.ParseAddr(value) // rejects octets above 255 and leading zeros
	if err != nil || address.IsLoopback() || strings.HasPrefix(value, "0.") {
		return score{}
	}
	return score{IP, 0.8, "IPv4 address"}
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
		if f.Entity == IP && !settings.entities[IP] {
			continue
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

// MaskPartial keeps the last four characters, or the first letter and the domain
// of an email address. The result can still count as personal data.
func MaskPartial(text string, options ...Option) string {
	return Replace(text, func(f Finding) string {
		switch f.Entity {
		case Email:
			name, domain, _ := strings.Cut(f.Value, "@")
			if len(name) < 2 {
				return "***@" + domain
			}
			return name[:1] + "***@" + domain
		case IP:
			parts := strings.Split(f.Value, ".")
			return parts[0] + "." + parts[1] + ".*.*"
		}
		hidden := -4
		for i := 0; i < len(f.Value); i++ {
			if isAlnum(f.Value[i]) {
				hidden++
			}
		}
		return strings.Map(func(r rune) rune {
			if r < utf8.RuneSelf && isAlnum(byte(r)) && hidden > 0 {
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
