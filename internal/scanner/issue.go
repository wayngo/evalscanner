package scanner

// Severity levels for issues. Use these constants so values stay consistent.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Issue is one security finding returned in POST /scan (Phase 4).
type Issue struct {
	RuleID      string `json:"ruleId"`
	Severity    string `json:"severity"`
	Message     string `json:"message"`
	Resource    string `json:"resource"`
	Container   string `json:"container"`
	Remediation string `json:"remediation"`
}

// ScanResponse is the successful POST /scan body: Phase 3 summary + Phase 4 issues.
type ScanResponse struct {
	ResourceKind    string  `json:"resourceKind"`
	ResourceName    string  `json:"resourceName"`
	ContainersFound int     `json:"containersFound"`
	Images          []string `json:"images"`
	Issues          []Issue `json:"issues"`
}

// FormatResource builds a stable resource label for issues, e.g. "Deployment/my-app".
func FormatResource(kind, name string) string {
	return kind + "/" + name
}
