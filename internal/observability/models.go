package observability

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

type TCLGrafanaRBAC struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata"`
	Spec              TCLGrafanaRBACSpec `json:"spec"`
}

type TCLGrafanaRBACSpec struct {
	Bindings []Binding `json:"binding"`
	Roles    []Role    `json:"role"`
}

type Binding struct {
	EntityName  string   `json:"entityName"`
	EntityEmail string   `json:"entityEmail,omitempty"`
	EntityType  string   `json:"entityType"`
	RoleRefs    []string `json:"roleRef"`
}

type Role struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Permission string `json:"permission"`
	RoleName   string `json:"roleName"`
}