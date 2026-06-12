package k8s

import (
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

var (
	ErrInvalidYAML     = errors.New("invalid YAML")
	ErrUnsupportedKind = errors.New("only Deployment resources are supported")
	ErrMissingKind     = errors.New("missing resource kind")
	ErrMissingName     = errors.New("missing metadata.name")
)

// ParseDeploymentYAML parses a YAML string and extracts Deployment fields for scanning.
func ParseDeploymentYAML(yamlText string) (ParseResult, error) {
	var dep Deployment
	if err := yaml.Unmarshal([]byte(yamlText), &dep); err != nil {
		return ParseResult{}, fmt.Errorf("%w: %s", ErrInvalidYAML, err.Error())
	}

	kind := strings.TrimSpace(dep.Kind)
	if kind == "" {
		return ParseResult{}, ErrMissingKind
	}
	if kind != "Deployment" {
		return ParseResult{}, fmt.Errorf("%w: got %q", ErrUnsupportedKind, kind)
	}

	name := strings.TrimSpace(dep.Metadata.Name)
	if name == "" {
		return ParseResult{}, ErrMissingName
	}

	containers := dep.Spec.Template.Spec.Containers
	images := make([]string, 0, len(containers))
	for _, c := range containers {
		if img := strings.TrimSpace(c.Image); img != "" {
			images = append(images, img)
		}
	}

	return ParseResult{
		ResourceKind:    kind,
		ResourceName:    name,
		ContainersFound: len(containers),
		Images:          images,
		Deployment:      dep,
	}, nil
}
