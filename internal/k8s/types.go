package k8s

// Deployment mirrors the parts of a Kubernetes Deployment we parse and scan.
type Deployment struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Spec PodSpec `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

// PodSpec is the pod template spec containing containers and volumes.
type PodSpec struct {
	Containers []Container `yaml:"containers"`
	Volumes    []Volume    `yaml:"volumes"`
}

// Container holds per-container fields from spec.template.spec.containers.
type Container struct {
	Name            string           `yaml:"name"`
	Image           string           `yaml:"image"`
	SecurityContext *SecurityContext `yaml:"securityContext"`
	Resources       *Resources       `yaml:"resources"`
}

// SecurityContext holds container-level security settings.
type SecurityContext struct {
	Privileged               *bool         `yaml:"privileged"`
	AllowPrivilegeEscalation *bool         `yaml:"allowPrivilegeEscalation"`
	RunAsNonRoot             *bool         `yaml:"runAsNonRoot"`
	RunAsUser                *int64        `yaml:"runAsUser"`
	Capabilities             *Capabilities `yaml:"capabilities"`
}

// Capabilities holds Linux capability add/drop lists.
type Capabilities struct {
	Add []string `yaml:"add"`
}

// Resources holds container resource requests and limits.
type Resources struct {
	Limits *ResourceList `yaml:"limits"`
}

// ResourceList holds CPU and memory values.
type ResourceList struct {
	CPU    string `yaml:"cpu"`
	Memory string `yaml:"memory"`
}

// Volume represents a pod volume definition.
type Volume struct {
	Name     string          `yaml:"name"`
	HostPath *HostPathVolume `yaml:"hostPath"`
}

// HostPathVolume maps a host directory into the pod.
type HostPathVolume struct {
	Path string `yaml:"path"`
}

// ParseResult holds extracted Deployment fields passed to the rule engine.
type ParseResult struct {
	ResourceKind    string
	ResourceName    string
	ContainersFound int
	Images          []string
	Deployment      Deployment
}
