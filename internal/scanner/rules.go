package scanner

import (
	"fmt"
	"strings"

	"github.com/wayngo/evalscanner/internal/k8s"
)

const (
	RuleNoLatestTag            = "NO_LATEST_TAG"
	RulePrivilegedMode         = "PRIVILEGED_MODE"
	RulePrivilegeEscalation    = "PRIVILEGE_ESCALATION"
	RuleRunAsRoot              = "RUN_AS_ROOT"
	RuleNoResourceLimits       = "NO_RESOURCE_LIMITS"
	RuleNoSecurityContext      = "NO_SECURITY_CONTEXT"
	RuleHostPathVolume         = "HOST_PATH_VOLUME"
	RuleDangerousCapabilities  = "DANGEROUS_CAPABILITIES"
)

var dangerousCapabilities = map[string]bool{
	"SYS_ADMIN":  true,
	"NET_ADMIN":  true,
	"SYS_PTRACE": true,
}

func runAllRules(parsed k8s.ParseResult) []Issue {
	var issues []Issue

	resource := parsed.ResourceName
	podSpec := parsed.Deployment.Spec.Template.Spec

	for _, container := range podSpec.Containers {
		containerName := strings.TrimSpace(container.Name)
		if containerName == "" {
			containerName = "unknown"
		}

		issues = append(issues, checkLatestTag(resource, containerName, container.Image)...)
		issues = append(issues, checkPrivilegedMode(resource, containerName, container.SecurityContext)...)
		issues = append(issues, checkPrivilegeEscalation(resource, containerName, container.SecurityContext)...)
		issues = append(issues, checkRunAsRoot(resource, containerName, container.SecurityContext)...)
		issues = append(issues, checkResourceLimits(resource, containerName, container.Resources)...)
		issues = append(issues, checkSecurityContext(resource, containerName, container.SecurityContext)...)
		issues = append(issues, checkDangerousCapabilities(resource, containerName, container.SecurityContext)...)
	}

	issues = append(issues, checkHostPathVolumes(resource, podSpec.Volumes)...)

	return issues
}

func checkLatestTag(resource, container, image string) []Issue {
	if !usesLatestTag(image) {
		return nil
	}

	msg := fmt.Sprintf("Container %q uses image %q with an unpinned tag (latest or implicit latest).", container, image)
	return []Issue{{
		RuleID:      RuleNoLatestTag,
		Severity:    SeverityMedium,
		Message:     msg,
		Resource:    resource,
		Container:   container,
		Remediation: "Use a specific image version tag instead of latest, e.g. nginx:1.25.3.",
	}}
}

func checkPrivilegedMode(resource, container string, sc *k8s.SecurityContext) []Issue {
	if sc == nil || sc.Privileged == nil || !*sc.Privileged {
		return nil
	}

	return []Issue{{
		RuleID:      RulePrivilegedMode,
		Severity:    SeverityCritical,
		Message:     fmt.Sprintf("Container %q runs in privileged mode.", container),
		Resource:    resource,
		Container:   container,
		Remediation: "Set securityContext.privileged to false or remove the privileged field.",
	}}
}

func checkPrivilegeEscalation(resource, container string, sc *k8s.SecurityContext) []Issue {
	// Treat missing securityContext or missing allowPrivilegeEscalation as risky.
	if sc != nil && sc.AllowPrivilegeEscalation != nil && !*sc.AllowPrivilegeEscalation {
		return nil
	}

	return []Issue{{
		RuleID:      RulePrivilegeEscalation,
		Severity:    SeverityHigh,
		Message:     fmt.Sprintf("Container %q allows privilege escalation or does not explicitly disable it.", container),
		Resource:    resource,
		Container:   container,
		Remediation: "Set securityContext.allowPrivilegeEscalation to false.",
	}}
}

func checkRunAsRoot(resource, container string, sc *k8s.SecurityContext) []Issue {
	if sc != nil && sc.RunAsNonRoot != nil && *sc.RunAsNonRoot {
		if sc.RunAsUser == nil || *sc.RunAsUser != 0 {
			return nil
		}
	}

	if sc != nil && sc.RunAsNonRoot == nil && sc.RunAsUser != nil && *sc.RunAsUser != 0 {
		return nil
	}

	return []Issue{{
		RuleID:      RuleRunAsRoot,
		Severity:    SeverityHigh,
		Message:     fmt.Sprintf("Container %q may run as root (missing securityContext, runAsNonRoot not true, or runAsUser is 0).", container),
		Resource:    resource,
		Container:   container,
		Remediation: "Set securityContext.runAsNonRoot to true and use a non-zero runAsUser value.",
	}}
}

func checkResourceLimits(resource, container string, res *k8s.Resources) []Issue {
	var missing []string

	if res == nil || res.Limits == nil || strings.TrimSpace(res.Limits.CPU) == "" {
		missing = append(missing, "cpu")
	}
	if res == nil || res.Limits == nil || strings.TrimSpace(res.Limits.Memory) == "" {
		missing = append(missing, "memory")
	}

	if len(missing) == 0 {
		return nil
	}

	return []Issue{{
		RuleID:      RuleNoResourceLimits,
		Severity:    SeverityMedium,
		Message:     fmt.Sprintf("Container %q is missing resource limits: %s.", container, strings.Join(missing, ", ")),
		Resource:    resource,
		Container:   container,
		Remediation: "Define resources.limits.cpu and resources.limits.memory for the container.",
	}}
}

func checkSecurityContext(resource, container string, sc *k8s.SecurityContext) []Issue {
	if sc != nil {
		return nil
	}

	return []Issue{{
		RuleID:      RuleNoSecurityContext,
		Severity:    SeverityMedium,
		Message:     fmt.Sprintf("Container %q has no securityContext defined.", container),
		Resource:    resource,
		Container:   container,
		Remediation: "Add a securityContext with safer defaults: runAsNonRoot: true, allowPrivilegeEscalation: false, and drop unnecessary capabilities.",
	}}
}

func checkHostPathVolumes(resource string, volumes []k8s.Volume) []Issue {
	var issues []Issue

	for _, vol := range volumes {
		if vol.HostPath == nil {
			continue
		}

		volName := strings.TrimSpace(vol.Name)
		if volName == "" {
			volName = "unknown"
		}

		issues = append(issues, Issue{
			RuleID:      RuleHostPathVolume,
			Severity:    SeverityHigh,
			Message:     fmt.Sprintf("Workload uses a hostPath volume %q mounting host path %q.", volName, vol.HostPath.Path),
			Resource:    resource,
			Container:   "",
			Remediation: "Avoid hostPath volumes unless absolutely required; prefer PVCs, ConfigMaps, or Secrets.",
		})
	}

	return issues
}

func checkDangerousCapabilities(resource, container string, sc *k8s.SecurityContext) []Issue {
	if sc == nil || sc.Capabilities == nil || len(sc.Capabilities.Add) == 0 {
		return nil
	}

	var found []string
	for _, cap := range sc.Capabilities.Add {
		upper := strings.ToUpper(strings.TrimSpace(cap))
		if dangerousCapabilities[upper] {
			found = append(found, upper)
		}
	}

	if len(found) == 0 {
		return nil
	}

	return []Issue{{
		RuleID:      RuleDangerousCapabilities,
		Severity:    SeverityCritical,
		Message:     fmt.Sprintf("Container %q adds dangerous capabilities: %s.", container, strings.Join(found, ", ")),
		Resource:    resource,
		Container:   container,
		Remediation: "Remove unnecessary capabilities from securityContext.capabilities.add; prefer dropping ALL and adding only what is required.",
	}}
}

// usesLatestTag reports whether an image uses :latest or an implicit latest tag.
func usesLatestTag(image string) bool {
	image = strings.TrimSpace(image)
	if image == "" {
		return false
	}

	// Digest-pinned images are not treated as latest.
	if strings.Contains(image, "@sha256:") {
		return false
	}

	// Use the image name after the last slash to avoid registry port confusion.
	ref := image
	if i := strings.LastIndex(image, "/"); i >= 0 {
		ref = image[i+1:]
	}

	colon := strings.LastIndex(ref, ":")
	if colon < 0 {
		// No tag specified — Kubernetes/Docker defaults to latest.
		return true
	}

	return ref[colon+1:] == "latest"
}
