package observability

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"

	"github.com/rs/zerolog"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

// addRole: append Role, dedupe by RoleName.
func TestAddRole(t *testing.T) {
	t.Run("adds role to nil slice", func(t *testing.T) {
		roles := addRole(nil, "vaultx-test-role", "Vaultx-test")
		if len(roles) != 1 {
			t.Fatalf("len(roles) = %d, want 1", len(roles))
		}
		r := roles[0]
		if r.RoleName != "vaultx-test-role" {
			t.Errorf("RoleName = %q, want vaultx-test-role", r.RoleName)
		}
		if r.Name != "Vaultx-test" {
			t.Errorf("Name = %q, want Vaultx-test", r.Name)
		}
		if r.Type != tclGrafanaRbacRoleType {
			t.Errorf("Type = %q, want %q", r.Type, tclGrafanaRbacRoleType)
		}
		if r.Permission != tclGrafanaRbacPermission {
			t.Errorf("Permission = %q, want %q", r.Permission, tclGrafanaRbacPermission)
		}
	})

	t.Run("adds role to empty (non-nil) slice", func(t *testing.T) {
		roles := addRole([]Role{}, "role-a", "folder-a")
		if len(roles) != 1 {
			t.Fatalf("len(roles) = %d, want 1", len(roles))
		}
	})

	t.Run("does not duplicate an existing role", func(t *testing.T) {
		existing := []Role{{RoleName: "vaultx-test-role", Name: "Vaultx-test"}}
		roles := addRole(existing, "vaultx-test-role", "Vaultx-test")
		if len(roles) != 1 {
			t.Errorf("len(roles) = %d, want 1 (no duplicate)", len(roles))
		}
	})

	t.Run("appends a different role and preserves the original", func(t *testing.T) {
		existing := []Role{{RoleName: "vaultx-ns1-role", Name: "Vaultx-ns1"}}
		roles := addRole(existing, "vaultx-ns2-role", "Vaultx-ns2")
		if len(roles) != 2 {
			t.Errorf("len(roles) = %d, want 2", len(roles))
		}
		roleNames := make(map[string]struct{})
		for _, r := range roles {
			roleNames[r.RoleName] = struct{}{}
		}
		if _, ok := roleNames["vaultx-ns1-role"]; !ok {
			t.Error("original role vaultx-ns1-role should be preserved after append")
		}
		if _, ok := roleNames["vaultx-ns2-role"]; !ok {
			t.Error("new role vaultx-ns2-role should be present after append")
		}
	})
}

// addBinding: user/group bindings and roleRef merges.
func TestAddBinding(t *testing.T) {
	t.Run("creates binding for new user member", func(t *testing.T) {
		members := []v1alpha1.Membership{
			{Name: "alice@example.com", Type: "user"},
		}
		bindings := addBinding(nil, members, "vaultx-ns-role")
		if len(bindings) != 1 {
			t.Fatalf("len(bindings) = %d, want 1", len(bindings))
		}
		b := bindings[0]
		if b.EntityName != "alice@example.com" {
			t.Errorf("EntityName = %q, want alice@example.com", b.EntityName)
		}
		if b.EntityType != tclGrafanaRbacEntityTypeUser {
			t.Errorf("EntityType = %q, want %q", b.EntityType, tclGrafanaRbacEntityTypeUser)
		}
		if b.EntityEmail != "alice@example.com" {
			t.Errorf("EntityEmail = %q, want alice@example.com", b.EntityEmail)
		}
		if len(b.RoleRefs) != 1 || b.RoleRefs[0] != "vaultx-ns-role" {
			t.Errorf("RoleRefs = %v, want [vaultx-ns-role]", b.RoleRefs)
		}
	})

	t.Run("creates binding for new group member", func(t *testing.T) {
		members := []v1alpha1.Membership{
			{Name: "team-alpha", Type: "group"},
		}
		bindings := addBinding(nil, members, "vaultx-ns-role")
		if len(bindings) != 1 {
			t.Fatalf("len(bindings) = %d, want 1", len(bindings))
		}
		b := bindings[0]
		if b.EntityType != tclGrafanaRbacEntityTypeTeam {
			t.Errorf("EntityType = %q, want %q", b.EntityType, tclGrafanaRbacEntityTypeTeam)
		}
		if b.EntityEmail != "" {
			t.Errorf("EntityEmail = %q, want empty string for group", b.EntityEmail)
		}
	})

	t.Run("adds new roleRef to existing binding and preserves original", func(t *testing.T) {
		existing := []Binding{
			{EntityName: "alice@example.com", EntityType: "user", RoleRefs: []string{"vaultx-ns1-role"}},
		}
		members := []v1alpha1.Membership{
			{Name: "alice@example.com", Type: "user"},
		}
		bindings := addBinding(existing, members, "vaultx-ns2-role")
		if len(bindings) != 1 {
			t.Fatalf("len(bindings) = %d, want 1", len(bindings))
		}
		if len(bindings[0].RoleRefs) != 2 {
			t.Errorf("RoleRefs len = %d, want 2", len(bindings[0].RoleRefs))
		}
		roleRefSet := make(map[string]struct{})
		for _, r := range bindings[0].RoleRefs {
			roleRefSet[r] = struct{}{}
		}
		if _, ok := roleRefSet["vaultx-ns1-role"]; !ok {
			t.Error("original roleRef vaultx-ns1-role should be preserved")
		}
		if _, ok := roleRefSet["vaultx-ns2-role"]; !ok {
			t.Error("new roleRef vaultx-ns2-role should be present")
		}
	})

	t.Run("does not duplicate roleRef in existing binding", func(t *testing.T) {
		existing := []Binding{
			{EntityName: "alice@example.com", RoleRefs: []string{"vaultx-ns-role"}},
		}
		members := []v1alpha1.Membership{
			{Name: "alice@example.com"},
		}
		bindings := addBinding(existing, members, "vaultx-ns-role")
		if len(bindings[0].RoleRefs) != 1 {
			t.Errorf("RoleRefs len = %d, want 1 (no duplicate)", len(bindings[0].RoleRefs))
		}
	})

	t.Run("nil members returns existing bindings unchanged", func(t *testing.T) {
		existing := []Binding{{EntityName: "alice@example.com", RoleRefs: []string{"role-1"}}}
		bindings := addBinding(existing, nil, "role-2")
		if len(bindings) != 1 {
			t.Errorf("len(bindings) = %d, want 1 (unchanged)", len(bindings))
		}
		if len(bindings[0].RoleRefs) != 1 {
			t.Errorf("RoleRefs len = %d, want 1 (unchanged)", len(bindings[0].RoleRefs))
		}
	})

	t.Run("creates bindings for multiple members", func(t *testing.T) {
		members := []v1alpha1.Membership{
			{Name: "alice@example.com", Type: "user"},
			{Name: "team-devs", Type: "group"},
		}
		bindings := addBinding(nil, members, "vaultx-ns-role")
		if len(bindings) != 2 {
			t.Errorf("len(bindings) = %d, want 2", len(bindings))
		}
	})
}

// newBindingFromMember: user vs group entity fields.
func TestNewBindingFromMember(t *testing.T) {
	tests := []struct {
		name      string
		member    v1alpha1.Membership
		roleName  string
		wantType  string
		wantEmail string
	}{
		{
			name:      "user member sets email and user type",
			member:    v1alpha1.Membership{Name: "alice@example.com", Type: "user"},
			roleName:  "vaultx-ns-role",
			wantType:  tclGrafanaRbacEntityTypeUser,
			wantEmail: "alice@example.com",
		},
		{
			name:      "group member sets team type and no email",
			member:    v1alpha1.Membership{Name: "team-devs", Type: "group"},
			roleName:  "vaultx-ns-role",
			wantType:  tclGrafanaRbacEntityTypeTeam,
			wantEmail: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := newBindingFromMember(tc.member, tc.roleName)
			if b.EntityName != tc.member.Name {
				t.Errorf("EntityName = %q, want %q", b.EntityName, tc.member.Name)
			}
			if b.EntityType != tc.wantType {
				t.Errorf("EntityType = %q, want %q", b.EntityType, tc.wantType)
			}
			if b.EntityEmail != tc.wantEmail {
				t.Errorf("EntityEmail = %q, want %q", b.EntityEmail, tc.wantEmail)
			}
			if len(b.RoleRefs) != 1 || b.RoleRefs[0] != tc.roleName {
				t.Errorf("RoleRefs = %v, want [%s]", b.RoleRefs, tc.roleName)
			}
		})
	}
}

// membershipSet: email keys for user memberships.
func TestMembershipSet(t *testing.T) {
	tests := []struct {
		name     string
		ns       *v1alpha1.OpenBaoNamespace
		wantLen  int
		wantKeys []string
	}{
		{
			name:    "empty memberships",
			ns:      &v1alpha1.OpenBaoNamespace{},
			wantLen: 0,
		},
		{
			name: "single member",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{{Name: "alice@example.com"}},
				},
			},
			wantLen:  1,
			wantKeys: []string{"alice@example.com"},
		},
		{
			name: "multiple members",
			ns: &v1alpha1.OpenBaoNamespace{
				Spec: v1alpha1.OpenBaoNamespaceSpec{
					Memberships: []v1alpha1.Membership{
						{Name: "alice@example.com"},
						{Name: "bob@example.com"},
						{Name: "team-devs"},
					},
				},
			},
			wantLen:  3,
			wantKeys: []string{"alice@example.com", "bob@example.com", "team-devs"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := membershipSet(tc.ns)
			if len(got) != tc.wantLen {
				t.Errorf("membershipSet() len = %d, want %d", len(got), tc.wantLen)
			}
			for _, key := range tc.wantKeys {
				if _, ok := got[key]; !ok {
					t.Errorf("membershipSet() missing key %q", key)
				}
			}
		})
	}
}

// isRequiredUpdate: length-based diff (see table for known false negatives).
func TestIsRequiredUpdate(t *testing.T) {
	tests := []struct {
		name    string
		actual  *TCLGrafanaRBAC
		desired *TCLGrafanaRBAC
		want    bool
	}{
		{
			name: "no change — same role and binding counts",
			actual: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{
					Roles:    []Role{{RoleName: "role-1"}},
					Bindings: []Binding{{EntityName: "alice"}},
				},
			},
			desired: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{
					Roles:    []Role{{RoleName: "role-1"}},
					Bindings: []Binding{{EntityName: "alice"}},
				},
			},
			want: false,
		},
		{
			name: "new role added",
			actual: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Roles: []Role{}},
			},
			desired: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Roles: []Role{{RoleName: "new-role"}}},
			},
			want: true,
		},
		{
			name: "new binding added",
			actual: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Bindings: []Binding{}},
			},
			desired: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Bindings: []Binding{{EntityName: "alice"}}},
			},
			want: true,
		},
		{
			name: "role removed",
			actual: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Roles: []Role{{RoleName: "role-1"}, {RoleName: "role-2"}}},
			},
			desired: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Roles: []Role{{RoleName: "role-1"}}},
			},
			want: true,
		},
		{
			name: "binding removed",
			actual: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Bindings: []Binding{{EntityName: "alice"}, {EntityName: "bob"}}},
			},
			desired: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Bindings: []Binding{{EntityName: "alice"}}},
			},
			want: true,
		},
		{
			name:    "both empty — no update needed",
			actual:  &TCLGrafanaRBAC{Spec: TCLGrafanaRBACSpec{}},
			desired: &TCLGrafanaRBAC{Spec: TCLGrafanaRBACSpec{}},
			want:    false,
		},
		{
			// Length-only check: same #roles, different names → false (limitation).
			name: "same role count but different role names — known false negative",
			actual: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Roles: []Role{{RoleName: "vaultx-ns1-role"}}},
			},
			desired: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Roles: []Role{{RoleName: "vaultx-ns2-role"}}},
			},
			want: false,
		},
		{
			name: "same binding count but different entity names - known false negative",
			actual: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Bindings: []Binding{{EntityName: "alice@example.com"}}},
			},
			desired: &TCLGrafanaRBAC{
				Spec: TCLGrafanaRBACSpec{Bindings: []Binding{{EntityName: "bob@example.com"}}},
			},
			want: false, // BUG: should be true - isRequiredUpdate does not compare entity names
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := isRequiredUpdate(tc.actual, tc.desired)
			if got != tc.want {
				t.Errorf("isRequiredUpdate() = %v, want %v", got, tc.want)
			}
		})
	}
}

// GrafanaRBACManager name helpers (RBAC name, role, folder, dashboard).
func TestGrafanaRBACNameHelpers(t *testing.T) {
	m := &GrafanaRBACManager{
		Logger:    zerolog.Nop(),
		Namespace: "tcl-monitoring",
	}

	t.Run("GetOpenBaoRoleName", func(t *testing.T) {
		got := m.GetOpenBaoRoleName("my-ns")
		want := "vaultx-my-ns-role"
		if got != want {
			t.Errorf("GetOpenBaoRoleName(%q) = %q, want %q", "my-ns", got, want)
		}
	})

	t.Run("GetOpenBaoRoleName with empty string", func(t *testing.T) {
		got := m.GetOpenBaoRoleName("")
		want := "vaultx--role"
		if got != want {
			t.Errorf("GetOpenBaoRoleName(%q) = %q, want %q", "", got, want)
		}
	})

	t.Run("getGrafanaRBACName uses namespace", func(t *testing.T) {
		got := m.getGrafanaRBACName()
		want := "tcl-monitoring-rbac"
		if got != want {
			t.Errorf("getGrafanaRBACName() = %q, want %q", got, want)
		}
	})

	t.Run("getOpenBaoFolderName", func(t *testing.T) {
		got := m.getOpenBaoFolderName("team-alpha")
		want := "Vaultx-team-alpha"
		if got != want {
			t.Errorf("getOpenBaoFolderName(%q) = %q, want %q", "team-alpha", got, want)
		}
	})

	t.Run("getRoleName", func(t *testing.T) {
		got := m.getRoleName("project-x")
		want := "tcl-monitoring-project-x-role"
		if got != want {
			t.Errorf("getRoleName(%q) = %q, want %q", "project-x", got, want)
		}
	})

	t.Run("getDashboardName", func(t *testing.T) {
		got := m.getDashboardName("project-x")
		want := "tcl-monitoring-project-x-metrics"
		if got != want {
			t.Errorf("getDashboardName(%q) = %q, want %q", "project-x", got, want)
		}
	})
}

// buildTclGrafanaRbac: merge desired roles/bindings into TCLGrafanaRBAC.
func TestBuildTclGrafanaRbac(t *testing.T) {
	m := &GrafanaRBACManager{
		Logger:    zerolog.Nop(),
		Namespace: "tcl-monitoring",
	}

	t.Run("no existing RBAC, memberships present — creates roles and bindings", func(t *testing.T) {
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "my-ns"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Name: "alice@example.com", Type: "user"},
				},
			},
		}
		result := m.buildTclGrafanaRbac(ob, nil)

		if result == nil {
			t.Fatal("buildTclGrafanaRbac() returned nil")
		}
		if result.Name != m.getGrafanaRBACName() {
			t.Errorf("Name = %q, want %q (generated name)", result.Name, m.getGrafanaRBACName())
		}
		if result.Namespace != m.Namespace {
			t.Errorf("Namespace = %q, want %q", result.Namespace, m.Namespace)
		}
		if result.Kind != tclGrafanaRbacKind {
			t.Errorf("Kind = %q, want %q", result.Kind, tclGrafanaRbacKind)
		}
		if result.APIVersion != gvr.GroupVersion().String() {
			t.Errorf("APIVersion = %q, want %q", result.APIVersion, gvr.GroupVersion().String())
		}
		if len(result.Spec.Roles) != 1 {
			t.Fatalf("Roles len = %d, want 1", len(result.Spec.Roles))
		}
		wantRoleName := m.GetOpenBaoRoleName(ob.Name)
		if result.Spec.Roles[0].RoleName != wantRoleName {
			t.Errorf("Role.RoleName = %q, want %q", result.Spec.Roles[0].RoleName, wantRoleName)
		}
		wantFolder := m.getOpenBaoFolderName(ob.Name)
		if result.Spec.Roles[0].Name != wantFolder {
			t.Errorf("Role.Name = %q, want %q", result.Spec.Roles[0].Name, wantFolder)
		}
		if len(result.Spec.Bindings) != 1 {
			t.Fatalf("Bindings len = %d, want 1", len(result.Spec.Bindings))
		}
		b0 := result.Spec.Bindings[0]
		if b0.EntityName != "alice@example.com" {
			t.Errorf("Binding.EntityName = %q, want alice@example.com", b0.EntityName)
		}
		if b0.EntityType != tclGrafanaRbacEntityTypeUser {
			t.Errorf("Binding.EntityType = %q, want %q", b0.EntityType, tclGrafanaRbacEntityTypeUser)
		}
		if b0.EntityEmail != "alice@example.com" {
			t.Errorf("Binding.EntityEmail = %q, want alice@example.com", b0.EntityEmail)
		}
		if len(b0.RoleRefs) != 1 || b0.RoleRefs[0] != wantRoleName {
			t.Errorf("Binding.RoleRefs = %v, want [%s]", b0.RoleRefs, wantRoleName)
		}
		if result.Spec.Roles[0].Type != tclGrafanaRbacRoleType || result.Spec.Roles[0].Permission != tclGrafanaRbacPermission {
			t.Errorf("Role Type/Permission = %q/%q, want %q/%q",
				result.Spec.Roles[0].Type, result.Spec.Roles[0].Permission, tclGrafanaRbacRoleType, tclGrafanaRbacPermission)
		}
	})

	t.Run("no existing RBAC, no memberships — empty roles and bindings", func(t *testing.T) {
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "empty-ns"},
		}
		result := m.buildTclGrafanaRbac(ob, nil)

		if len(result.Spec.Roles) != 0 {
			t.Errorf("Roles len = %d, want 0 when no memberships", len(result.Spec.Roles))
		}
		if len(result.Spec.Bindings) != 0 {
			t.Errorf("Bindings len = %d, want 0 when no memberships", len(result.Spec.Bindings))
		}
	})

	t.Run("existing RBAC — preserves its name over the generated one", func(t *testing.T) {
		existingRBAC := &TCLGrafanaRBAC{
			ObjectMeta: metav1.ObjectMeta{Name: "custom-rbac-name"},
		}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "ns-x"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Name: "alice@example.com", Type: "user"},
				},
			},
		}
		result := m.buildTclGrafanaRbac(ob, existingRBAC)

		if result.Name != "custom-rbac-name" {
			t.Errorf("Name = %q, want custom-rbac-name (preserved from existing RBAC)", result.Name)
		}
	})

	t.Run("existing RBAC with entries — new membership is appended, existing is preserved", func(t *testing.T) {
		existingRBAC := &TCLGrafanaRBAC{
			ObjectMeta: metav1.ObjectMeta{Name: "custom-rbac-name"},
			Spec: TCLGrafanaRBACSpec{
				Roles: []Role{
					{RoleName: "vaultx-other-ns-role", Name: "Vaultx-other"},
				},
				Bindings: []Binding{
					{EntityName: "bob@example.com", RoleRefs: []string{"vaultx-other-ns-role"}},
				},
			},
		}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "new-ns"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{
					{Name: "alice@example.com", Type: "user"},
				},
			},
		}
		result := m.buildTclGrafanaRbac(ob, existingRBAC)

		if len(result.Spec.Roles) != 2 {
			t.Errorf("Roles len = %d, want 2 (existing + new namespace role)", len(result.Spec.Roles))
		}
		if len(result.Spec.Bindings) != 2 {
			t.Errorf("Bindings len = %d, want 2 (existing bob + new alice)", len(result.Spec.Bindings))
		}
		roleNames := make(map[string]struct{})
		for _, r := range result.Spec.Roles {
			roleNames[r.RoleName] = struct{}{}
		}
		if _, ok := roleNames["vaultx-other-ns-role"]; !ok {
			t.Error("existing role vaultx-other-ns-role should be preserved")
		}
		if _, ok := roleNames[m.GetOpenBaoRoleName("new-ns")]; !ok {
			t.Errorf("new role %q should be added", m.GetOpenBaoRoleName("new-ns"))
		}
		newRole := m.GetOpenBaoRoleName("new-ns")
		var aliceBinding *Binding
		for i := range result.Spec.Bindings {
			if result.Spec.Bindings[i].EntityName == "alice@example.com" {
				aliceBinding = &result.Spec.Bindings[i]
				break
			}
		}
		if aliceBinding == nil {
			t.Fatal("expected binding for alice@example.com")
		}
		if aliceBinding.EntityType != tclGrafanaRbacEntityTypeUser || aliceBinding.EntityEmail != "alice@example.com" {
			t.Errorf("alice binding user fields = type %q email %q", aliceBinding.EntityType, aliceBinding.EntityEmail)
		}
		hasNew := false
		for _, ref := range aliceBinding.RoleRefs {
			if ref == newRole {
				hasNew = true
			}
		}
		if !hasNew {
			t.Errorf("alice RoleRefs %v should include %q", aliceBinding.RoleRefs, newRole)
		}
	})

	t.Run("existing RBAC with entries, no new memberships — no new roles or bindings added", func(t *testing.T) {
		existingRBAC := &TCLGrafanaRBAC{
			ObjectMeta: metav1.ObjectMeta{Name: "some-rbac"},
			Spec: TCLGrafanaRBACSpec{
				Roles:    []Role{{RoleName: "vaultx-ns1-role"}},
				Bindings: []Binding{{EntityName: "alice@example.com"}},
			},
		}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "ns-no-members"},
			// no memberships
		}
		result := m.buildTclGrafanaRbac(ob, existingRBAC)

		if len(result.Spec.Roles) != 1 {
			t.Errorf("Roles len = %d, want 1 (unchanged)", len(result.Spec.Roles))
		}
		if len(result.Spec.Bindings) != 1 {
			t.Errorf("Bindings len = %d, want 1 (unchanged)", len(result.Spec.Bindings))
		}
	})
}

// Name helpers honor GrafanaRBACManager.Namespace.
func TestGrafanaRBACNameHelpers_DifferentNamespaces(t *testing.T) {
	m := &GrafanaRBACManager{
		Logger:    zerolog.Nop(),
		Namespace: "other-ns",
	}

	if got := m.getGrafanaRBACName(); got != "other-ns-rbac" {
		t.Errorf("getGrafanaRBACName() = %q, want other-ns-rbac", got)
	}
	if got := m.getRoleName("foo"); got != "other-ns-foo-role" {
		t.Errorf("getRoleName(foo) = %q, want other-ns-foo-role", got)
	}
	if got := m.getDashboardName("foo"); got != "other-ns-foo-metrics" {
		t.Errorf("getDashboardName(foo) = %q, want other-ns-foo-metrics", got)
	}
}

const testGrafanaRBACNS = "tcl-monitoring"

// testDynamicClientForGrafana: fake dynamic client with TCLGrafanaRBAC GVR.
func testDynamicClientForGrafana(objects ...runtime.Object) *dynamicfake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvr: "TCLGrafanaRBACList",
	}
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, objects...)
}

func testUnstructuredRBAC(t *testing.T, rbac *TCLGrafanaRBAC) *unstructured.Unstructured {
	t.Helper()
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(rbac)
	if err != nil {
		t.Fatalf("ToUnstructured: %v", err)
	}
	u := &unstructured.Unstructured{Object: raw}
	u.SetGroupVersionKind(schema.GroupVersionKind{
		Group: gvr.Group, Version: gvr.Version, Kind: tclGrafanaRbacKind,
	})
	return u
}

// GetGrafanaRBAC: 0/2/1 items, list errors.
func TestGetGrafanaRBAC_Table(t *testing.T) {
	ctx := context.Background()
	ob := &v1alpha1.OpenBaoNamespace{ObjectMeta: metav1.ObjectMeta{Name: "any"}}

	t.Run("empty list returns nil", func(t *testing.T) {
		m := &GrafanaRBACManager{
			Logger: zerolog.Nop(), Dync: testDynamicClientForGrafana(), Namespace: testGrafanaRBACNS,
		}
		got, err := m.GetGrafanaRBAC(ctx, ob)
		if err != nil {
			t.Fatalf("GetGrafanaRBAC: %v", err)
		}
		if got != nil {
			t.Fatalf("got %#v, want nil", got)
		}
	})

	t.Run("two items returns error", func(t *testing.T) {
		u1 := testUnstructuredRBAC(t, &TCLGrafanaRBAC{
			TypeMeta:   metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
			ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: testGrafanaRBACNS},
		})
		u2 := testUnstructuredRBAC(t, &TCLGrafanaRBAC{
			TypeMeta:   metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
			ObjectMeta: metav1.ObjectMeta{Name: "b", Namespace: testGrafanaRBACNS},
		})
		m := &GrafanaRBACManager{
			Logger: zerolog.Nop(), Dync: testDynamicClientForGrafana(u1, u2), Namespace: testGrafanaRBACNS,
		}
		_, err := m.GetGrafanaRBAC(ctx, ob)
		if err == nil {
			t.Fatal("expected error when two TCLGrafanaRBAC objects exist")
		}
		if !strings.Contains(err.Error(), "expected exactly one") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("one item round-trips", func(t *testing.T) {
		name := "tcl-monitoring-rbac"
		u := testUnstructuredRBAC(t, &TCLGrafanaRBAC{
			TypeMeta:   metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testGrafanaRBACNS},
			Spec: TCLGrafanaRBACSpec{
				Roles:    []Role{{RoleName: "r1", Name: "folder1"}},
				Bindings: []Binding{{EntityName: "alice@x.com", RoleRefs: []string{"r1"}}},
			},
		})
		m := &GrafanaRBACManager{
			Logger: zerolog.Nop(), Dync: testDynamicClientForGrafana(u), Namespace: testGrafanaRBACNS,
		}
		got, err := m.GetGrafanaRBAC(ctx, ob)
		if err != nil {
			t.Fatalf("GetGrafanaRBAC: %v", err)
		}
		if got == nil || got.Name != name {
			t.Fatalf("got = %#v", got)
		}
		if len(got.Spec.Roles) != 1 || got.Spec.Roles[0].RoleName != "r1" {
			t.Errorf("Roles = %#v", got.Spec.Roles)
		}
	})

	t.Run("list API error propagates", func(t *testing.T) {
		dc := testDynamicClientForGrafana()
		dc.Fake.PrependReactor("list", "tclgrafanarbacs", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("list apiserver error")
		})
		m := &GrafanaRBACManager{
			Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS,
		}
		_, err := m.GetGrafanaRBAC(ctx, ob)
		if err == nil {
			t.Fatal("GetGrafanaRBAC: expected error on list failure")
		}
		if !strings.Contains(err.Error(), "list apiserver error") {
			t.Errorf("err = %v, want 'list apiserver error'", err)
		}
	})
}

// Reconcile: create/update/noop/double-reconcile (table subtests).
func TestGrafanaRBACManager_Reconcile_Table(t *testing.T) {
	ctx := context.Background()

	t.Run("creates CR when none exists and memberships present", func(t *testing.T) {
		dc := testDynamicClientForGrafana()
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "proj-a"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{{Name: "u@example.com", Type: "user"}},
			},
		}
		if err := m.Reconcile(ctx, ob); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		ul, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(ul.Items) != 1 {
			t.Fatalf("want 1 TCLGrafanaRBAC, got %d", len(ul.Items))
		}
		seed := &GrafanaRBACManager{Logger: zerolog.Nop(), Namespace: testGrafanaRBACNS}
		var parsed TCLGrafanaRBAC
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(ul.Items[0].Object, &parsed); err != nil {
			t.Fatalf("FromUnstructured: %v", err)
		}
		wantRole := seed.GetOpenBaoRoleName("proj-a")
		wantFolder := seed.getOpenBaoFolderName("proj-a")
		if len(parsed.Spec.Roles) != 1 {
			t.Fatalf("Roles len = %d, want 1", len(parsed.Spec.Roles))
		}
		if parsed.Spec.Roles[0].RoleName != wantRole || parsed.Spec.Roles[0].Name != wantFolder {
			t.Errorf("Role = %+v, want RoleName %q Name %q", parsed.Spec.Roles[0], wantRole, wantFolder)
		}
		if parsed.Spec.Roles[0].Type != tclGrafanaRbacRoleType || parsed.Spec.Roles[0].Permission != tclGrafanaRbacPermission {
			t.Errorf("Role Type/Permission = %q/%q", parsed.Spec.Roles[0].Type, parsed.Spec.Roles[0].Permission)
		}
		if len(parsed.Spec.Bindings) != 1 {
			t.Fatalf("Bindings len = %d, want 1", len(parsed.Spec.Bindings))
		}
		b := parsed.Spec.Bindings[0]
		if b.EntityName != "u@example.com" || b.EntityType != tclGrafanaRbacEntityTypeUser {
			t.Errorf("Binding entity = %q type %q, want u@example.com / user", b.EntityName, b.EntityType)
		}
		if len(b.RoleRefs) != 1 || b.RoleRefs[0] != wantRole {
			t.Errorf("RoleRefs = %v, want [%s]", b.RoleRefs, wantRole)
		}
	})

	t.Run("noop when cluster already matches desired shape", func(t *testing.T) {
		seed := &GrafanaRBACManager{Logger: zerolog.Nop(), Namespace: testGrafanaRBACNS}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "proj-b"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{{Name: "u@example.com", Type: "user"}},
			},
		}
		desired := seed.buildTclGrafanaRbac(ob, nil)
		desired.ResourceVersion = "rv-stable"
		u := testUnstructuredRBAC(t, desired)
		dc := testDynamicClientForGrafana(u)
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

		before, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).Get(ctx, desired.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Get before: %v", err)
		}
		if err := m.Reconcile(ctx, ob); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		after, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).Get(ctx, desired.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Get after: %v", err)
		}
		if after.GetResourceVersion() != before.GetResourceVersion() {
			t.Errorf("resourceVersion changed %q -> %q, want no update", before.GetResourceVersion(), after.GetResourceVersion())
		}
	})

	t.Run("updates when existing has fewer roles than desired", func(t *testing.T) {
		seed := &GrafanaRBACManager{Logger: zerolog.Nop(), Namespace: testGrafanaRBACNS}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "proj-c"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{{Name: "u@example.com", Type: "user"}},
			},
		}
		existing := &TCLGrafanaRBAC{
			TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
			ObjectMeta: metav1.ObjectMeta{
				Name: seed.getGrafanaRBACName(), Namespace: testGrafanaRBACNS, ResourceVersion: "v1",
			},
			Spec: TCLGrafanaRBACSpec{Roles: nil, Bindings: nil},
		}
		u := testUnstructuredRBAC(t, existing)
		dc := testDynamicClientForGrafana(u)
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

		if err := m.Reconcile(ctx, ob); err != nil {
			t.Fatalf("Reconcile: %v", err)
		}
		after, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).Get(ctx, existing.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Get after: %v", err)
		}
		var parsed TCLGrafanaRBAC
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(after.Object, &parsed); err != nil {
			t.Fatalf("FromUnstructured: %v", err)
		}
		want := seed.buildTclGrafanaRbac(ob, nil)
		if len(parsed.Spec.Roles) != len(want.Spec.Roles) {
			t.Fatalf("Roles len = %d, want %d", len(parsed.Spec.Roles), len(want.Spec.Roles))
		}
		if parsed.Spec.Roles[0].RoleName != want.Spec.Roles[0].RoleName ||
			parsed.Spec.Roles[0].Name != want.Spec.Roles[0].Name {
			t.Errorf("Role = %+v, want %+v", parsed.Spec.Roles[0], want.Spec.Roles[0])
		}
		if len(parsed.Spec.Bindings) != len(want.Spec.Bindings) {
			t.Fatalf("Bindings len = %d, want %d", len(parsed.Spec.Bindings), len(want.Spec.Bindings))
		}
		gotBinding := parsed.Spec.Bindings[0]
		wantBinding := want.Spec.Bindings[0]
		if gotBinding.EntityName != wantBinding.EntityName {
			t.Errorf("Binding.EntityName = %q, want %q", gotBinding.EntityName, wantBinding.EntityName)
		}
		if gotBinding.EntityType != wantBinding.EntityType {
			t.Errorf("Binding.EntityType = %q, want %q", gotBinding.EntityType, wantBinding.EntityType)
		}
		if gotBinding.EntityEmail != wantBinding.EntityEmail {
			t.Errorf("Binding.EntityEmail = %q, want %q", gotBinding.EntityEmail, wantBinding.EntityEmail)
		}
		if !reflect.DeepEqual(gotBinding.RoleRefs, wantBinding.RoleRefs) {
			t.Errorf("Binding.RoleRefs = %v, want %v", gotBinding.RoleRefs, wantBinding.RoleRefs)
		}
	})

	t.Run("Reconcile twice does not duplicate roles or bindings", func(t *testing.T) {
		dc := testDynamicClientForGrafana()
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "proj-idemp-graf"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{{Name: "u@example.com", Type: "user"}},
			},
		}
		if err := m.Reconcile(ctx, ob); err != nil {
			t.Fatalf("first Reconcile: %v", err)
		}
		if err := m.Reconcile(ctx, ob); err != nil {
			t.Fatalf("second Reconcile: %v", err)
		}
		ul, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(ul.Items) != 1 {
			t.Fatalf("want 1 TCLGrafanaRBAC, got %d", len(ul.Items))
		}
		var parsed TCLGrafanaRBAC
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(ul.Items[0].Object, &parsed); err != nil {
			t.Fatalf("FromUnstructured: %v", err)
		}
		seenRoles := make(map[string]int)
		for _, r := range parsed.Spec.Roles {
			seenRoles[r.RoleName]++
		}
		for rn, n := range seenRoles {
			if n != 1 {
				t.Errorf("role %q appears %d times, want 1", rn, n)
			}
		}
		seenEntities := make(map[string]int)
		for _, b := range parsed.Spec.Bindings {
			seenEntities[b.EntityName]++
		}
		for en, n := range seenEntities {
			if n != 1 {
				t.Errorf("binding entity %q appears %d times, want 1", en, n)
			}
		}
	})
}

// Existing CR + new membership: adds binding without duplicating role.
func TestGrafanaRBACManager_Reconcile_PartialExistingAddsMissingBinding(t *testing.T) {
	ctx := context.Background()
	seed := &GrafanaRBACManager{Logger: zerolog.Nop(), Namespace: testGrafanaRBACNS}
	nsName := "proj-partial"
	roleName := seed.GetOpenBaoRoleName(nsName)
	folderName := seed.getOpenBaoFolderName(nsName)
	existing := &TCLGrafanaRBAC{
		TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
		ObjectMeta: metav1.ObjectMeta{
			Name: seed.getGrafanaRBACName(), Namespace: testGrafanaRBACNS, ResourceVersion: "v0",
		},
		Spec: TCLGrafanaRBACSpec{
			Roles: []Role{
				{RoleName: roleName, Name: folderName, Type: tclGrafanaRbacRoleType, Permission: tclGrafanaRbacPermission},
			},
			Bindings: []Binding{
				{EntityName: "alice@example.com", EntityType: tclGrafanaRbacEntityTypeUser, EntityEmail: "alice@example.com", RoleRefs: []string{roleName}},
			},
		},
	}
	u := testUnstructuredRBAC(t, existing)
	dc := testDynamicClientForGrafana(u)
	m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: nsName},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{Name: "alice@example.com", Type: "user"},
				{Name: "bob@example.com", Type: "user"},
			},
		},
	}
	if err := m.Reconcile(ctx, ob); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	after, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).Get(ctx, existing.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get after: %v", err)
	}
	var parsed TCLGrafanaRBAC
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(after.Object, &parsed); err != nil {
		t.Fatalf("FromUnstructured: %v", err)
	}
	if len(parsed.Spec.Roles) != 1 || parsed.Spec.Roles[0].RoleName != roleName {
		t.Fatalf("expected single role %q, got %#v", roleName, parsed.Spec.Roles)
	}
	if len(parsed.Spec.Bindings) != 2 {
		t.Fatalf("bindings len = %d, want 2 (alice kept + bob added)", len(parsed.Spec.Bindings))
	}
	byEntity := make(map[string]Binding)
	for _, b := range parsed.Spec.Bindings {
		byEntity[b.EntityName] = b
	}
	alice, ok := byEntity["alice@example.com"]
	if !ok {
		t.Fatal("missing alice binding")
	}
	if len(alice.RoleRefs) != 1 || alice.RoleRefs[0] != roleName {
		t.Errorf("alice RoleRefs = %v, want [%s]", alice.RoleRefs, roleName)
	}
	bob, ok := byEntity["bob@example.com"]
	if !ok {
		t.Fatal("missing bob binding (partial add)")
	}
	if bob.EntityType != tclGrafanaRbacEntityTypeUser || bob.EntityEmail != "bob@example.com" {
		t.Errorf("bob binding fields = type %q email %q", bob.EntityType, bob.EntityEmail)
	}
	if len(bob.RoleRefs) != 1 || bob.RoleRefs[0] != roleName {
		t.Errorf("bob RoleRefs = %v, want [%s]", bob.RoleRefs, roleName)
	}
}

// DeleteRoleAndBinding: last role removed deletes CR when empty.
func TestGrafanaRBACManager_DeleteRoleAndBinding_RemovesCRWhenEmpty(t *testing.T) {
	ctx := context.Background()
	roleName := "vaultx-proj-d-role"
	rbac := &TCLGrafanaRBAC{
		TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
		ObjectMeta: metav1.ObjectMeta{
			Name: "tcl-monitoring-rbac", Namespace: testGrafanaRBACNS, ResourceVersion: "1",
		},
		Spec: TCLGrafanaRBACSpec{
			Roles:    []Role{{RoleName: roleName, Name: "Vaultx-proj-d"}},
			Bindings: []Binding{{EntityName: "a@b.com", RoleRefs: []string{roleName}}},
		},
	}
	u := testUnstructuredRBAC(t, rbac)
	dc := testDynamicClientForGrafana(u)
	m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

	if err := m.DeleteRoleAndBinding(ctx, rbac, roleName); err != nil {
		t.Fatalf("DeleteRoleAndBinding: %v", err)
	}
	ul, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ul.Items) != 0 {
		t.Errorf("expected CR deleted when roles and bindings empty, got %d items", len(ul.Items))
	}
}

// CleanupBindingsNotInSpec: drops bindings not in spec.
func TestGrafanaRBACManager_CleanupBindingsNotInSpec_RemovesStaleBinding(t *testing.T) {
	ctx := context.Background()
	nsName := "proj-e"
	roleName := (&GrafanaRBACManager{Namespace: testGrafanaRBACNS}).GetOpenBaoRoleName(nsName)

	rbac := &TCLGrafanaRBAC{
		TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
		ObjectMeta: metav1.ObjectMeta{
			Name: "tcl-monitoring-rbac", Namespace: testGrafanaRBACNS, ResourceVersion: "9",
		},
		Spec: TCLGrafanaRBACSpec{
			Roles: []Role{{RoleName: roleName, Name: "Vaultx-proj-e"}},
			Bindings: []Binding{
				{EntityName: "keep@example.com", RoleRefs: []string{roleName}},
				{EntityName: "gone@example.com", RoleRefs: []string{roleName}},
			},
		},
	}
	u := testUnstructuredRBAC(t, rbac)
	dc := testDynamicClientForGrafana(u)
	m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: nsName},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{{Name: "keep@example.com", Type: "user"}},
		},
	}

	if err := m.CleanupBindingsNotInSpec(ctx, rbac, ob); err != nil {
		t.Fatalf("CleanupBindingsNotInSpec: %v", err)
	}

	after, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).Get(ctx, rbac.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get after: %v", err)
	}
	var parsed TCLGrafanaRBAC
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(after.Object, &parsed); err != nil {
		t.Fatalf("FromUnstructured: %v", err)
	}
	for _, b := range parsed.Spec.Bindings {
		if b.EntityName == "gone@example.com" {
			t.Fatal("stale binding gone@example.com should be removed")
		}
	}
	if len(parsed.Spec.Bindings) != 1 || parsed.Spec.Bindings[0].EntityName != "keep@example.com" {
		t.Fatalf("bindings = %#v", parsed.Spec.Bindings)
	}
}

// DeleteRoleAndBinding when some roles/bindings remain.
func TestGrafanaRBACManager_DeleteRoleAndBinding_Partial(t *testing.T) {
	ctx := context.Background()

	t.Run("removes only the named role; CR updated (not deleted) when other roles remain", func(t *testing.T) {
		roleName := "vaultx-proj-del-role"
		rbac := &TCLGrafanaRBAC{
			TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
			ObjectMeta: metav1.ObjectMeta{
				Name: "tcl-monitoring-rbac", Namespace: testGrafanaRBACNS, ResourceVersion: "1",
			},
			Spec: TCLGrafanaRBACSpec{
				Roles: []Role{
					{RoleName: roleName, Name: "Vaultx-proj-del"},
					{RoleName: "vaultx-other-role", Name: "Vaultx-other"},
				},
				Bindings: []Binding{
					{EntityName: "a@b.com", RoleRefs: []string{roleName}},
				},
			},
		}
		u := testUnstructuredRBAC(t, rbac)
		dc := testDynamicClientForGrafana(u)
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

		if err := m.DeleteRoleAndBinding(ctx, rbac, roleName); err != nil {
			t.Fatalf("DeleteRoleAndBinding: %v", err)
		}

		ul, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(ul.Items) != 1 {
			t.Errorf("expected CR to remain (other roles present), got %d items", len(ul.Items))
		}
		var parsed TCLGrafanaRBAC
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(ul.Items[0].Object, &parsed); err != nil {
			t.Fatalf("FromUnstructured: %v", err)
		}
		if len(parsed.Spec.Roles) != 1 || parsed.Spec.Roles[0].RoleName != "vaultx-other-role" {
			t.Errorf("expected only vaultx-other-role to remain, got %v", parsed.Spec.Roles)
		}
		if parsed.Spec.Roles[0].Name != "Vaultx-other" {
			t.Errorf("remaining role folder Name = %q, want Vaultx-other", parsed.Spec.Roles[0].Name)
		}
		if len(parsed.Spec.Bindings) != 0 {
			t.Errorf("expected no bindings after role+ref removal, got %#v", parsed.Spec.Bindings)
		}
	})

	t.Run("binding with multiple roleRefs — only the matching ref removed; binding preserved", func(t *testing.T) {
		roleName := "vaultx-ns1-role"
		rbac := &TCLGrafanaRBAC{
			TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
			ObjectMeta: metav1.ObjectMeta{
				Name: "tcl-monitoring-rbac", Namespace: testGrafanaRBACNS, ResourceVersion: "2",
			},
			Spec: TCLGrafanaRBACSpec{
				Roles: []Role{
					{RoleName: "vaultx-ns2-role", Name: "Vaultx-ns2"},
				},
				Bindings: []Binding{
					{EntityName: "a@b.com", RoleRefs: []string{roleName, "vaultx-ns2-role"}},
				},
			},
		}
		u := testUnstructuredRBAC(t, rbac)
		dc := testDynamicClientForGrafana(u)
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

		if err := m.DeleteRoleAndBinding(ctx, rbac, roleName); err != nil {
			t.Fatalf("DeleteRoleAndBinding: %v", err)
		}

		after, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).Get(ctx, rbac.Name, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("Get after: %v", err)
		}
		var parsed TCLGrafanaRBAC
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(after.Object, &parsed); err != nil {
			t.Fatalf("FromUnstructured: %v", err)
		}
		if len(parsed.Spec.Bindings) != 1 {
			t.Fatalf("expected 1 binding to remain, got %d", len(parsed.Spec.Bindings))
		}
		if len(parsed.Spec.Bindings[0].RoleRefs) != 1 || parsed.Spec.Bindings[0].RoleRefs[0] != "vaultx-ns2-role" {
			t.Errorf("expected only vaultx-ns2-role to remain, got %v", parsed.Spec.Bindings[0].RoleRefs)
		}
	})
}

// Same-length specs with different role/binding content: isRequiredUpdate stays false.
func TestReconcile_SameLengthDifferentContent(t *testing.T) {
	actual := &TCLGrafanaRBAC{
		Spec: TCLGrafanaRBACSpec{
			Roles: []Role{
				{RoleName: "wrong-role", Name: "Wrong-folder", Type: tclGrafanaRbacRoleType, Permission: tclGrafanaRbacPermission},
			},
			Bindings: []Binding{
				{EntityName: "user@example.com", EntityType: tclGrafanaRbacEntityTypeUser, EntityEmail: "user@example.com", RoleRefs: []string{"wrong-role"}},
			},
		},
	}
	desired := &TCLGrafanaRBAC{
		Spec: TCLGrafanaRBACSpec{
			Roles: []Role{
				{RoleName: "expected-role", Name: "Expected-folder", Type: tclGrafanaRbacRoleType, Permission: tclGrafanaRbacPermission},
			},
			Bindings: []Binding{
				{EntityName: "user@example.com", EntityType: tclGrafanaRbacEntityTypeUser, EntityEmail: "user@example.com", RoleRefs: []string{"expected-role"}},
			},
		},
	}

	if isRequiredUpdate(actual, desired) {
		t.Fatal("isRequiredUpdate unexpectedly returned true; current behavior should ignore content-only differences")
	}
	if reflect.DeepEqual(actual.Spec, desired.Spec) {
		t.Fatal("test setup invalid: actual and desired specs should differ in content")
	}
}

// CleanupBindingsNotInSpec: nil bindings → no-op.
func TestGrafanaRBACManager_CleanupBindingsNotInSpec_NilBindings(t *testing.T) {
	ctx := context.Background()
	dc := testDynamicClientForGrafana()
	m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

	rbac := &TCLGrafanaRBAC{
		Spec: TCLGrafanaRBACSpec{Bindings: nil},
	}
	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: "some-ns"},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{{Name: "alice@example.com"}},
		},
	}

	if err := m.CleanupBindingsNotInSpec(ctx, rbac, ob); err != nil {
		t.Fatalf("CleanupBindingsNotInSpec() with nil bindings should return nil, got: %v", err)
	}
}

// Stale bindings removed, empty roles → CR deleted.
func TestGrafanaRBACManager_CleanupBindingsNotInSpec_CRBecomesEmpty(t *testing.T) {
	ctx := context.Background()
	nsName := "proj-del-all"
	roleName := (&GrafanaRBACManager{Namespace: testGrafanaRBACNS}).GetOpenBaoRoleName(nsName)

	rbac := &TCLGrafanaRBAC{
		TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
		ObjectMeta: metav1.ObjectMeta{
			Name: "tcl-monitoring-rbac", Namespace: testGrafanaRBACNS, ResourceVersion: "5",
		},
		Spec: TCLGrafanaRBACSpec{
			Roles: nil,
			Bindings: []Binding{
				{EntityName: "gone@example.com", RoleRefs: []string{roleName}},
			},
		},
	}
	u := testUnstructuredRBAC(t, rbac)
	dc := testDynamicClientForGrafana(u)
	m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: nsName},
	}

	if err := m.CleanupBindingsNotInSpec(ctx, rbac, ob); err != nil {
		t.Fatalf("CleanupBindingsNotInSpec: %v", err)
	}

	ul, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ul.Items) != 0 {
		t.Errorf("expected CR deleted when both roles and bindings become empty, got %d items", len(ul.Items))
	}
}

// All bindings still in spec → no removals.
func TestGrafanaRBACManager_CleanupBindingsNotInSpec_AllBindingsRetained(t *testing.T) {
	ctx := context.Background()
	nsName := "proj-keep-all"
	roleName := (&GrafanaRBACManager{Namespace: testGrafanaRBACNS}).GetOpenBaoRoleName(nsName)

	rbac := &TCLGrafanaRBAC{
		TypeMeta: metav1.TypeMeta{APIVersion: gvr.GroupVersion().String(), Kind: tclGrafanaRbacKind},
		ObjectMeta: metav1.ObjectMeta{
			Name: "tcl-monitoring-rbac", Namespace: testGrafanaRBACNS, ResourceVersion: "7",
		},
		Spec: TCLGrafanaRBACSpec{
			Roles: []Role{{RoleName: roleName}},
			Bindings: []Binding{
				{EntityName: "alice@example.com", RoleRefs: []string{roleName}},
				{EntityName: "bob@example.com", RoleRefs: []string{roleName}},
			},
		},
	}
	u := testUnstructuredRBAC(t, rbac)
	dc := testDynamicClientForGrafana(u)
	m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}

	ob := &v1alpha1.OpenBaoNamespace{
		ObjectMeta: metav1.ObjectMeta{Name: nsName},
		Spec: v1alpha1.OpenBaoNamespaceSpec{
			Memberships: []v1alpha1.Membership{
				{Name: "alice@example.com", Type: "user"},
				{Name: "bob@example.com", Type: "user"},
			},
		},
	}

	if err := m.CleanupBindingsNotInSpec(ctx, rbac, ob); err != nil {
		t.Fatalf("CleanupBindingsNotInSpec: %v", err)
	}

	after, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).Get(ctx, rbac.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get after: %v", err)
	}
	var parsed TCLGrafanaRBAC
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(after.Object, &parsed); err != nil {
		t.Fatalf("FromUnstructured: %v", err)
	}
	if len(parsed.Spec.Bindings) != 2 {
		t.Errorf("expected 2 bindings to remain (all valid), got %d", len(parsed.Spec.Bindings))
	}
}

// Reconcile: list error; no memberships still creates empty CR.
func TestGrafanaRBACManager_Reconcile_Errors(t *testing.T) {
	ctx := context.Background()

	t.Run("GetGrafanaRBAC error propagates from Reconcile", func(t *testing.T) {
		dc := testDynamicClientForGrafana()
		dc.Fake.PrependReactor("list", "tclgrafanarbacs", func(_ k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("list error")
		})
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "proj-err"},
			Spec: v1alpha1.OpenBaoNamespaceSpec{
				Memberships: []v1alpha1.Membership{{Name: "u@example.com", Type: "user"}},
			},
		}
		if err := m.Reconcile(ctx, ob); err == nil {
			t.Fatal("Reconcile: expected error when GetGrafanaRBAC fails")
		}
	})

	t.Run("Reconcile with no memberships creates an empty RBAC CR when none exists", func(t *testing.T) {
		dc := testDynamicClientForGrafana()
		m := &GrafanaRBACManager{Logger: zerolog.Nop(), Dync: dc, Namespace: testGrafanaRBACNS}
		ob := &v1alpha1.OpenBaoNamespace{
			ObjectMeta: metav1.ObjectMeta{Name: "proj-no-members"},
		}
		if err := m.Reconcile(ctx, ob); err != nil {
			t.Fatalf("Reconcile: unexpected error: %v", err)
		}
		ul, err := dc.Resource(gvr).Namespace(testGrafanaRBACNS).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(ul.Items) != 1 {
			t.Errorf("expected 1 RBAC CR (empty) to be created, got %d", len(ul.Items))
		}
	})
}
