package scanner

import "github.com/wayngo/evalscanner/internal/k8s"

// RunRules evaluates all security rules against parsed Kubernetes data.
func RunRules(parsed k8s.ParseResult) []Issue {
	return runAllRules(parsed)
}

// BuildResponse combines Phase 3 parse output with Phase 4 rule results.
func BuildResponse(parsed k8s.ParseResult, issues []Issue) ScanResponse {
	if issues == nil {
		issues = []Issue{}
	}
	return ScanResponse{
		ResourceKind:    parsed.ResourceKind,
		ResourceName:    parsed.ResourceName,
		ContainersFound: parsed.ContainersFound,
		Images:          parsed.Images,
		Issues:          issues,
	}
}
