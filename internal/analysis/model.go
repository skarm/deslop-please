// Package analysis defines the versioned report and evidence shared by analysis and rendering.
package analysis

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Severity is the configured reporting level of a finding.
type Severity string

// Info, Warning, and Error list the supported levels from lowest to highest.
const (
	Info    Severity = "info"
	Warning Severity = "warning"
	Error   Severity = "error"
)

// Rank orders the levels by severity and returns zero for an unrecognized level.
func (s Severity) Rank() int {
	switch s {
	case Info:
		return 1
	case Warning:
		return 2
	case Error:
		return 3
	default:
		return 0
	}
}

// Certainty records how directly the analysis can establish a relationship or finding.
type Certainty string

// Direct, Inferred, and Unknown describe the available semantic evidence.
const (
	Direct   Certainty = "direct"
	Inferred Certainty = "inferred"
	Unknown  Certainty = "unknown"
)

// Category distinguishes a recorded fact from a candidate for architectural review.
type Category string

// Fact and Candidate are the supported finding categories.
const (
	Fact      Category = "fact"
	Candidate Category = "candidate"
)

// Status describes how much of the requested analysis could be completed.
type Status string

// Complete, Partial, and Failed describe the overall outcome of an analysis.
const (
	Complete Status = "complete"
	Partial  Status = "partial"
	Failed   Status = "failed"
)

// Location records a physical file position and optionally an exclusive end.
// Lines and Unicode code point columns are one-based.
type Location struct {
	Path      string `json:"path" yaml:"path"`
	Line      int    `json:"line" yaml:"line"`
	Column    int    `json:"column" yaml:"column"`
	EndLine   int    `json:"endLine,omitempty" yaml:"endLine,omitempty"`
	EndColumn int    `json:"endColumn,omitempty" yaml:"endColumn,omitempty"`
}

// Evidence identifies an observation supporting a finding or inventory record.
type Evidence struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Order   int    `json:"order,omitempty"`
	Subject string `json:"subject"`
	Target  string `json:"target,omitempty"`
	// PathFrom and PathTo identify the endpoints of a projected witness. Subject
	// and Target still name the original relationship at Location.
	PathFrom  string    `json:"pathFrom,omitempty"`
	PathTo    string    `json:"pathTo,omitempty"`
	Location  *Location `json:"location,omitempty"`
	Profile   string    `json:"profile"`
	Scope     string    `json:"scope,omitempty"`
	Certainty Certainty `json:"certainty"`
	Reason    string    `json:"reason,omitempty"`
}

// Evidence kinds shared by rules, baseline comparison, and report rendering.
const (
	EvidenceCycleStep         = "cycle-step"
	EvidenceCycleMember       = "cycle-member"
	EvidenceCycleRelationship = "cycle-relationship"
	EvidenceCycleWitnessLimit = "cycle-witness-limit"
	EvidenceFieldPrefix       = "field-"
)

// ComparisonVersion is the comparable evidence version shared by rules and baseline.
const ComparisonVersion = 1

// Comparison holds the versioned keys that a baseline can compare. Complete
// indicates whether the keys capture all of the finding's comparable evidence.
type Comparison struct {
	Version  int      `json:"version"`
	Keys     []string `json:"keys,omitempty"`
	Complete bool     `json:"complete"`
}

// Suppression decision states used in report audit records.
const (
	SuppressionExpired    = "expired"
	SuppressionSuppressed = "suppressed"
	SuppressionShadowed   = "shadowed"
)

// SuppressionDecision records the outcome of a matching suppression selector.
type SuppressionDecision struct {
	State    string `json:"state"`
	Selector string `json:"selector"`
	Reason   string `json:"reason"`
	Expires  string `json:"expires,omitempty"`
}

// SuppressionAudit records matching decisions and counts any omitted decisions.
type SuppressionAudit struct {
	Decisions []SuppressionDecision `json:"decisions"`
	Omitted   int                   `json:"omitted,omitempty"`
}

// Baseline states used in findings and report summaries.
const (
	BaselineNew      = "new"
	BaselineExisting = "existing"
	BaselineWorsened = "worsened"
	BaselineChanged  = "changed"
	BaselineUnknown  = "unknown"
	BaselineResolved = "resolved"
)

// BaselineDelta counts comparable evidence keys added or removed since the baseline.
type BaselineDelta struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// OwnerCount counts field accesses attributed to an owner under the rule's boundary.
type OwnerCount struct {
	Owner string `json:"owner"`
	Count int    `json:"count"`
}

// FieldNeighbor identifies another field attributed to the same declaring type.
type FieldNeighbor struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// FieldNeighbors summarizes external accesses observed for neighboring fields.
type FieldNeighbors struct {
	ExternallyAccessed              []FieldNeighbor `json:"externallyAccessed"`
	NoExternalAccessObserved        []FieldNeighbor `json:"noExternalAccessObserved"`
	ExternallyAccessedOmitted       int             `json:"externallyAccessedOmitted,omitempty"`
	NoExternalAccessObservedOmitted int             `json:"noExternalAccessObservedOmitted,omitempty"`
}

// Finding is a rule diagnostic with supporting evidence and a stable identity.
type Finding struct {
	RuleID            string             `json:"ruleId"`
	RuleVersion       string             `json:"ruleVersion"`
	Severity          Severity           `json:"severity"`
	Confidence        Certainty          `json:"confidence"`
	Category          Category           `json:"category"`
	Message           string             `json:"message"`
	Subject           string             `json:"subject"`
	Package           string             `json:"package,omitempty"`
	Identity          string             `json:"-"`
	Location          *Location          `json:"location,omitempty"`
	Related           []Location         `json:"related,omitempty"`
	Evidence          []Evidence         `json:"evidence,omitempty"`
	Metrics           map[string]float64 `json:"metrics,omitempty"`
	OwnerCounts       []OwnerCount       `json:"ownerCounts,omitempty"`
	FieldNeighbors    *FieldNeighbors    `json:"fieldNeighbors,omitempty"`
	Fingerprint       string             `json:"fingerprint"`
	Profiles          []string           `json:"profiles"`
	Hypothesis        string             `json:"hypothesis,omitempty"`
	Comparison        *Comparison        `json:"comparableEvidence,omitempty"`
	Baseline          string             `json:"baseline,omitempty"`
	BaselineEvidence  *BaselineDelta     `json:"baselineEvidence,omitempty"`
	Suppression       string             `json:"suppression,omitempty"`
	SuppressionReason string             `json:"suppressionReason,omitempty"`
	SuppressionAudit  *SuppressionAudit  `json:"suppressionAudit,omitempty"`
	// LegacySuppressionPath preserves path selectors when a rule changes its displayed location.
	LegacySuppressionPath string `json:"-"`
}

// Inventory conventions for navigation-depth reports.
const (
	ItemNavigation            = "navigation"
	NavigationThresholdSuffix = "Threshold"
)

// Metric keys shared by rule producers and text rendering.
const (
	MetricCycleAnchorPackagePairs = "witnessAnchorPackagePairs"
	MetricCycleMembers            = "members"
	MetricCycleRelationships      = "relationships"
	MetricCycleWitnessLength      = "witnessLength"
	MetricFieldAccesses           = "accesses"
	MetricFieldOwners             = "owners"
	MetricDepthShown              = "shown"
	MetricDepthHidden             = "hidden"
	MetricDepthWidest             = "widest"
	MetricDepthThreshold          = "threshold"
)

// Item is an inventory record produced by a rule.
type Item struct {
	RuleID   string             `json:"ruleId"`
	Kind     string             `json:"kind"`
	Subject  string             `json:"subject"`
	Package  string             `json:"package,omitempty"`
	Location *Location          `json:"location,omitempty"`
	Values   map[string]float64 `json:"values,omitempty"`
	Evidence []Evidence         `json:"evidence,omitempty"`
	Detail   string             `json:"detail,omitempty"`
}

// ReviewHint poses a question for a human reviewer and may cite report evidence.
type ReviewHint struct {
	RuleID      string   `json:"ruleId"`
	Subject     string   `json:"subject,omitempty"`
	Question    string   `json:"question"`
	EvidenceIDs []string `json:"evidenceIds,omitempty"`
}

// Rule execution states used in reports.
const (
	RuleRan                  = "ran"
	RuleSkippedIncomplete    = "skipped-incomplete"
	RuleFailed               = "failed"
	RuleSkippedNotConfigured = "skipped-not-configured"
)

// RuleStatus records whether a particular rule ran and why it was skipped or failed.
type RuleStatus struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Status  string `json:"status"`
	Reason  string `json:"reason,omitempty"`
}

// Issue records a problem encountered while loading or analyzing the project.
type Issue struct {
	Kind     string    `json:"kind" yaml:"kind"`
	Package  string    `json:"package,omitempty" yaml:"package,omitempty"`
	Location *Location `json:"location,omitempty" yaml:"location,omitempty"`
	Message  string    `json:"message" yaml:"message"`
}

// Report contains versioned analysis results and the coverage needed to interpret them.
type Report struct {
	SchemaVersion   int            `json:"schemaVersion"`
	ToolVersion     string         `json:"toolVersion"`
	Status          Status         `json:"status"`
	Coverage        Coverage       `json:"coverage"`
	Rules           []RuleStatus   `json:"rules"`
	Findings        []Finding      `json:"findings"`
	Inventory       []Item         `json:"inventory"`
	ReviewHints     []ReviewHint   `json:"reviewHints"`
	Issues          []Issue        `json:"issues"`
	BaselineSummary map[string]int `json:"baselineSummary,omitempty"`
	AsOf            string         `json:"asOf,omitempty"`
}

// BuildProfile records the build settings used to select and load files.
type BuildProfile struct {
	GOOS      string   `json:"goos"`
	GOARCH    string   `json:"goarch"`
	Tags      []string `json:"tags"`
	Tests     bool     `json:"tests"`
	Workspace bool     `json:"workspace"`
	Offline   bool     `json:"offline"`
	Vendor    bool     `json:"vendor"`
	CGO       bool     `json:"cgo"`
}

// SkippedPackage records a package omitted by the effective build profile.
type SkippedPackage struct {
	Package string `json:"package"`
	Reason  string `json:"reason"`
}

// Coverage describes the scope of the analysis and the capabilities available to rules.
type Coverage struct {
	Build           *BuildProfile    `json:"build,omitempty"`
	Profile         string           `json:"profile"`
	GoVersion       string           `json:"goVersion"`
	Patterns        []string         `json:"patterns"`
	Packages        []string         `json:"packages"`
	SkippedPackages []SkippedPackage `json:"skippedPackages,omitempty"`
	Capabilities    []string         `json:"capabilities"`
	Fingerprint     string           `json:"fingerprint"`
	LegacyScope     string           `json:"-"`
	ConfigSource    string           `json:"configSource"`
}

// Capability names used to record which inputs were available to rules.
const (
	CapabilityPackages              = "packages"
	CapabilityTypedSyntax           = "typed-syntax"
	CapabilityObservedImports       = "observed-imports"
	CapabilitySemanticIndex         = "semantic-index"
	CapabilityDependencyGraphs      = "dependency-graphs"
	CapabilityPackageGraph          = "package-graph"
	CapabilityOwnerGraph            = "owner-graph"
	CapabilitySemanticModuleContext = "semantic-module-context"
)

// NewReport initializes a report with the current schema and empty result lists.
func NewReport(version string) Report {
	const reportSchemaVersion = 1

	return Report{
		SchemaVersion: reportSchemaVersion, ToolVersion: version, Status: Complete,
		Rules: []RuleStatus{}, Findings: []Finding{}, Inventory: []Item{}, ReviewHints: []ReviewHint{}, Issues: []Issue{},
	}
}

// Fingerprint frames fields so no combination of embedded separators can alias another tuple.
func Fingerprint(fields ...string) string {
	h := sha256.New()

	// Reuse the same framing buffer for the short fields common in reports.
	// Long fields are written separately so the scratch space remains bounded.
	var frame [binary.MaxVarintLen64 + 128]byte
	for _, field := range fields {
		size := binary.PutUvarint(frame[:], uint64(len(field)))
		if len(field) <= len(frame)-size {
			size += copy(frame[size:], field)
			h.Write(frame[:size])
		} else {
			h.Write(frame[:size])

			var chunk [1024]byte
			for len(field) != 0 {
				n := copy(chunk[:], field)
				h.Write(chunk[:n])
				field = field[n:]
			}
		}
	}

	var digest [sha256.Size]byte

	return encodeFingerprint(h.Sum(digest[:0]))
}

// FingerprintBytes frames a single field like Fingerprint without converting
// an existing byte buffer to a string.
func FingerprintBytes(field []byte) string {
	h := sha256.New()

	var frame [binary.MaxVarintLen64]byte

	size := binary.PutUvarint(frame[:], uint64(len(field)))
	h.Write(frame[:size])
	h.Write(field)

	var digest [sha256.Size]byte

	return encodeFingerprint(h.Sum(digest[:0]))
}

func encodeFingerprint(digest []byte) string {
	var encoded [2 * sha256.Size]byte

	hex.Encode(encoded[:], digest)

	return string(encoded[:])
}

// ValidFingerprint reports whether s is a lowercase hex-encoded SHA-256 fingerprint.
func ValidFingerprint(s string) bool {
	return len(s) == 2*sha256.Size && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	})
}

// Normalize validates finding identities, assigns fingerprints and missing
// evidence IDs, and puts report records in canonical order. It mutates the
// report in place and may update earlier findings before returning an error.
func (r *Report) Normalize() error {
	const findingFingerprintVersion = "1"

	seen := make(map[string]struct{}, len(r.Findings))
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.RuleID == "" || f.RuleVersion == "" || f.Subject == "" || f.Message == "" ||
			f.Severity.Rank() == 0 || (f.Category != Fact && f.Category != Candidate) ||
			!slices.Contains([]Certainty{Direct, Inferred, Unknown}, f.Confidence) {
			return fmt.Errorf("invalid finding from rule %q", f.RuleID)
		}

		f.Fingerprint = Fingerprint(findingFingerprintVersion, f.RuleID, f.RuleVersion, f.Subject, f.Identity)
		if _, exists := seen[f.Fingerprint]; exists {
			return fmt.Errorf("duplicate finding identity from rule %q", f.RuleID)
		}

		seen[f.Fingerprint] = struct{}{}
		slices.Sort(f.Profiles)
		f.Profiles = slices.Compact(f.Profiles)
		slices.SortFunc(f.Related, compareLocation)
		f.Related = slices.Compact(f.Related)
		normalizeEvidence(f.Evidence)

		if f.Comparison != nil {
			slices.Sort(f.Comparison.Keys)
			f.Comparison.Keys = slices.Compact(f.Comparison.Keys)
		}
	}

	for i := range r.Inventory {
		normalizeEvidence(r.Inventory[i].Evidence)
	}

	slices.SortFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(slices.Compare(a.Profiles, b.Profiles), cmp.Compare(a.Package, b.Package),
			compareLocation(location(a.Location), location(b.Location)), cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Fingerprint, b.Fingerprint))
	})
	slices.SortFunc(r.Rules, func(a, b RuleStatus) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortStableFunc(r.Inventory, func(a, b Item) int {
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Subject, b.Subject),
			compareLocation(location(a.Location), location(b.Location)), cmp.Compare(a.Kind, b.Kind))
	})
	slices.SortStableFunc(r.ReviewHints, func(a, b ReviewHint) int {
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Question, b.Question))
	})
	slices.SortStableFunc(r.Issues, func(a, b Issue) int {
		return cmp.Or(cmp.Compare(a.Package, b.Package), compareLocation(location(a.Location), location(b.Location)),
			cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Message, b.Message))
	})

	return nil
}

func normalizeEvidence(evidence []Evidence) {
	const evidenceFingerprintVersion = "evidence-1"

	for i := range evidence {
		e := &evidence[i]
		if e.ID != "" {
			continue
		}

		l := location(e.Location)

		fields := []string{
			evidenceFingerprintVersion, e.Kind, e.Subject, e.Target, e.Profile, strconv.Itoa(e.Order),
			l.Path, strconv.Itoa(l.Line), strconv.Itoa(l.Column),
		}
		if e.PathFrom != "" && e.PathTo != "" {
			fields = append(fields, e.PathFrom, e.PathTo)
		}

		e.ID = Fingerprint(fields...)
	}

	slices.SortStableFunc(evidence, func(a, b Evidence) int {
		return cmp.Or(compareLocation(location(a.Location), location(b.Location)), cmp.Compare(a.ID, b.ID))
	})
}

func location(l *Location) Location {
	if l == nil {
		return Location{}
	}

	return *l
}

func compareLocation(a, b Location) int {
	return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column),
		cmp.Compare(a.EndLine, b.EndLine), cmp.Compare(a.EndColumn, b.EndColumn))
}
