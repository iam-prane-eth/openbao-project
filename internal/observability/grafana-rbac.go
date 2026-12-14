package observability

import (
	"context"
	"fmt"
	v1alpha1 "openbao-project/pkg/apis/openbao-project/v1alpha1"
	"slices"

	"github.com/pkg/errors"
	"github.com/rs/zerolog"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
)

type GrafanaRBACManager struct {
	Logger    zerolog.Logger
	Dync      dynamic.Interface
	Namespace string // tcl-monitoring
}

// GrafanaRBACReconciler is implemented by *GrafanaRBACManager; the controller depends on this for tests.
type GrafanaRBACReconciler interface {
	GetGrafanaRBAC(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) (*TCLGrafanaRBAC, error)
	DeleteRoleAndBinding(ctx context.Context, tcl *TCLGrafanaRBAC, roleName string) error
	CleanupBindingsNotInSpec(ctx context.Context, tcl *TCLGrafanaRBAC, ob *v1alpha1.OpenBaoNamespace) error
	Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error
	GetOpenBaoRoleName(obName string) string
}

const (
	tclGrafanaRbacKind           = "TCLGrafanaRBAC"
	tclGrafanaRbacRoleType       = "folder"
	tclGrafanaRbacPermission     = "view"
	tclGrafanaRbacEntityTypeTeam = "team"
	tclGrafanaRbacEntityTypeUser = "user"
)

var gvr = schema.GroupVersionResource{
	Version:  "v1alpha1",
	Group:    "example.com",
	Resource: "tclgrafanarbacs",
}

func (m *GrafanaRBACManager) Reconcile(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) error {
	m.Logger.Info().Msgf("Reconciling TCL Grafana RBAC for project %s", ob.Name)

	actualRBAC, err := m.GetGrafanaRBAC(ctx, ob)
	if err != nil {
		return errors.Wrapf(err, "failed to get existing tcl-grafana-rbac for project %s", ob.Name)
	}

	desiredRBAC := m.buildTclGrafanaRbac(ob, actualRBAC)

	if actualRBAC == nil {
		m.Logger.Info().
			Str("rbacName", desiredRBAC.Name).
			Msg("No existing Grafana RBAC found, creating new RBAC")
		if err := m.createGrafanaRBAC(ctx, desiredRBAC); err != nil {
			return errors.Wrapf(err, "failed to get create tcl-grafana-rbac for project %s", ob.Name)
		}
		m.Logger.Info().
			Str("rbacName", desiredRBAC.Name).
			Msg("Grafana RBAC created successfully")
	} else {
		if !isRequiredUpdate(actualRBAC, desiredRBAC) {
			m.Logger.Info().
				Str("rbacName", actualRBAC.Name).
				Msg("Grafana RBAC is already up to date, no changes required")
			return nil
		}
		desiredRBAC.ResourceVersion = actualRBAC.ResourceVersion
		if err := m.updateGrafanaRBAC(ctx, desiredRBAC); err != nil {
			return errors.Wrapf(err, "failed to get update tcl-grafana-rbac for project %s", ob.Name)
		}
		m.Logger.Info().
			Str("rbacName", actualRBAC.Name).
			Msg("Grafana RBAC updated successfully")
	}

	return nil
}

func (m *GrafanaRBACManager) buildTclGrafanaRbac(ob *v1alpha1.OpenBaoNamespace, existingRBAC *TCLGrafanaRBAC) *TCLGrafanaRBAC {

	rbacName := m.getGrafanaRBACName()
	var existingRoles []Role
	var existingBindings []Binding
	if existingRBAC != nil {
		rbacName = existingRBAC.Name
		existingRoles = existingRBAC.Spec.Roles
		existingBindings = existingRBAC.Spec.Bindings
	}

	roleName := m.GetOpenBaoRoleName(ob.Name)
	dashboardName := m.getOpenBaoFolderName(ob.Name)

	// only add role if memberships exist
	if len(ob.Spec.Memberships) > 0 {
		existingRoles = addRole(existingRoles, roleName, dashboardName)
		existingBindings = addBinding(existingBindings, ob.Spec.Memberships, roleName)
	}

	return &TCLGrafanaRBAC{
		TypeMeta: metav1.TypeMeta{
			APIVersion: gvr.GroupVersion().String(),
			Kind:       tclGrafanaRbacKind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:      rbacName,
			Namespace: m.Namespace,
		},
		Spec: TCLGrafanaRBACSpec{
			Roles:    existingRoles,
			Bindings: existingBindings,
		},
	}
}

func addRole(existingRoles []Role, roleName, dashboardName string) []Role {
	if existingRoles == nil {
		existingRoles = []Role{}
	}

	for _, r := range existingRoles {
		if r.RoleName == roleName {
			return existingRoles
		}
	}

	return append(existingRoles, Role{
		RoleName:   roleName,
		Name:       dashboardName,
		Type:       tclGrafanaRbacRoleType,
		Permission: tclGrafanaRbacPermission,
	})
}

func addBinding(existingBindings []Binding, members []v1alpha1.Membership, roleName string) []Binding {
	if existingBindings == nil {
		existingBindings = []Binding{}
	}

	if members == nil {
		return existingBindings
	}

	for _, member := range members {
		foundExisting := false
		for i := range existingBindings {
			b := &existingBindings[i]

			if b.EntityName == member.Name {
				foundExisting = true
				if !slices.Contains(b.RoleRefs, roleName) {
					b.RoleRefs = append(b.RoleRefs, roleName)
				}
				break
			}
		}

		if !foundExisting {
			newBinding := newBindingFromMember(member, roleName)
			existingBindings = append(existingBindings, newBinding)
		}
	}
	return existingBindings
}

func newBindingFromMember(member v1alpha1.Membership, roleName string) Binding {
	newBinding := Binding{
		EntityName: member.Name,
		RoleRefs:   []string{roleName},
	}

	if member.Type == "user" {
		newBinding.EntityType = tclGrafanaRbacEntityTypeUser
		newBinding.EntityEmail = member.Name
	} else {
		newBinding.EntityType = tclGrafanaRbacEntityTypeTeam
	}
	return newBinding
}

func (m *GrafanaRBACManager) GetGrafanaRBAC(ctx context.Context, ob *v1alpha1.OpenBaoNamespace) (*TCLGrafanaRBAC, error) {
	var grafanaRBAC TCLGrafanaRBAC

	listGrafanaRBAC, err := m.Dync.
		Resource(gvr).
		Namespace("").
		List(ctx, metav1.ListOptions{})

	if err != nil {
		return nil, err
	}

	if len(listGrafanaRBAC.Items) == 0 {
		// No RBAC CR exists yet
		return nil, nil
	} else if len(listGrafanaRBAC.Items) > 1 {
		return nil, fmt.Errorf(
			"expected exactly one TCLGrafanaRBAC across the cluster, found %d",
			len(listGrafanaRBAC.Items),
		)
	}

	err = runtime.DefaultUnstructuredConverter.FromUnstructured(
		listGrafanaRBAC.Items[0].Object,
		&grafanaRBAC,
	)

	return &grafanaRBAC, nil
}

func (m *GrafanaRBACManager) getGrafanaRBACName() string {
	return fmt.Sprintf("%s-rbac", m.Namespace)
}

func (m *GrafanaRBACManager) getOpenBaoFolderName(obName string) string {
	return fmt.Sprintf("Vaultx-%s", obName)
}

func (m *GrafanaRBACManager) GetOpenBaoRoleName(obName string) string {
	return fmt.Sprintf("vaultx-%s-role", obName)
}

func (m *GrafanaRBACManager) DeleteRoleAndBinding(ctx context.Context, tclGrafanaRbac *TCLGrafanaRBAC, roleName string) error {
	if tclGrafanaRbac.Spec.Roles != nil {
		for i := len(tclGrafanaRbac.Spec.Roles) - 1; i >= 0; i-- {
			if tclGrafanaRbac.Spec.Roles[i].RoleName == roleName {
				m.Logger.Info().
					Str("roleName", roleName).
					Msg("Deleting Grafana role")
				tclGrafanaRbac.Spec.Roles = append(tclGrafanaRbac.Spec.Roles[:i], tclGrafanaRbac.Spec.Roles[i+1:]...)
				break
			}
		}
	}

	if tclGrafanaRbac.Spec.Bindings != nil {
		for i := len(tclGrafanaRbac.Spec.Bindings) - 1; i >= 0; i-- {
			b := &tclGrafanaRbac.Spec.Bindings[i]
			for j := len(b.RoleRefs) - 1; j >= 0; j-- {
				if b.RoleRefs[j] == roleName {
					m.Logger.Info().
						Str("entity", b.EntityName).
						Str("roleRef", roleName).
						Msg("Removing roleRef from binding")
					b.RoleRefs = append(b.RoleRefs[:j], b.RoleRefs[j+1:]...)
				}
			}

			// Delete the entire binding if RoleRefs is now empty
			if len(b.RoleRefs) == 0 {
				m.Logger.Info().
					Str("entity", b.EntityName).
					Msg("Binding has no remaining roleRefs, deleting binding")
				tclGrafanaRbac.Spec.Bindings = append(tclGrafanaRbac.Spec.Bindings[:i], tclGrafanaRbac.Spec.Bindings[i+1:]...)
			}
		}
	}

	if len(tclGrafanaRbac.Spec.Roles) == 0 && len(tclGrafanaRbac.Spec.Bindings) == 0 {
		m.Logger.Info().
			Msg("Grafana RBAC CR is empty, deleting resource")
		return m.deleteGrafanaRBAC(ctx, tclGrafanaRbac.Namespace, tclGrafanaRbac.Name)
	}

	return m.updateGrafanaRBAC(ctx, tclGrafanaRbac)
}

func membershipSet(ns *v1alpha1.OpenBaoNamespace) map[string]struct{} {
	set := make(map[string]struct{})

	for _, m := range ns.Spec.Memberships {
		set[m.Name] = struct{}{}
	}

	return set
}

func (m *GrafanaRBACManager) CleanupBindingsNotInSpec(
	ctx context.Context,
	tclGrafanaRbac *TCLGrafanaRBAC,
	ob *v1alpha1.OpenBaoNamespace,
) error {

	if tclGrafanaRbac.Spec.Bindings == nil {
		m.Logger.Info().
			Msg("No Grafana RBAC bindings present, nothing to clean up")
		return nil
	}

	roleName := m.GetOpenBaoRoleName(ob.Name)
	validMemberships := membershipSet(ob)

	for i := len(tclGrafanaRbac.Spec.Bindings) - 1; i >= 0; i-- {
		b := &tclGrafanaRbac.Spec.Bindings[i]

		// If binding entity still exists in CR → keep it
		if _, ok := validMemberships[b.EntityName]; ok {
			continue
		}

		removed := false
		// Remove ONLY this namespace roleRef
		for j := len(b.RoleRefs) - 1; j >= 0; j-- {
			if b.RoleRefs[j] == roleName {
				m.Logger.Info().
					Str("entity", b.EntityName).
					Str("roleRef", roleName).
					Msg("Removing roleRef from binding")
				b.RoleRefs =
					append(b.RoleRefs[:j], b.RoleRefs[j+1:]...)
				removed = true
			}
		}

		// If no roles left → delete binding
		if removed && len(b.RoleRefs) == 0 {
			m.Logger.Info().
				Str("entity", b.EntityName).
				Msg("Binding has no remaining roleRefs, deleting binding")
			tclGrafanaRbac.Spec.Bindings =
				append(
					tclGrafanaRbac.Spec.Bindings[:i],
					tclGrafanaRbac.Spec.Bindings[i+1:]...,
				)
		}
	}

	// If RBAC CR becomes empty → delete it
	if len(tclGrafanaRbac.Spec.Roles) == 0 &&
		len(tclGrafanaRbac.Spec.Bindings) == 0 {

		m.Logger.Info().
			Msg("Grafana RBAC CR is empty after cleanup, deleting resource")

		return m.deleteGrafanaRBAC(
			ctx,
			tclGrafanaRbac.Namespace,
			tclGrafanaRbac.Name,
		)
	}

	return m.updateGrafanaRBAC(ctx, tclGrafanaRbac)
}

func (m *GrafanaRBACManager) createGrafanaRBAC(ctx context.Context, desired *TCLGrafanaRBAC) error {
	unstructuredObj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(desired)
	if err != nil {
		return err
	}

	unstructuredCR := &unstructured.Unstructured{Object: unstructuredObj}
	_, err = m.Dync.Resource(gvr).Namespace(desired.Namespace).Create(ctx, unstructuredCR, metav1.CreateOptions{})
	if err != nil {
		return err
	}

	return nil
}

func (m *GrafanaRBACManager) updateGrafanaRBAC(ctx context.Context, desired *TCLGrafanaRBAC) error {
	unstructuredObj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(desired)
	if err != nil {
		return err
	}

	unstructuredCR := &unstructured.Unstructured{Object: unstructuredObj}
	_, err = m.Dync.Resource(gvr).Namespace(desired.Namespace).Update(ctx, unstructuredCR, metav1.UpdateOptions{})
	if err != nil {
		return err
	}

	return nil
}

func (m *GrafanaRBACManager) deleteGrafanaRBAC(ctx context.Context, namespace, name string) error {
	if err := m.Dync.Resource(gvr).Namespace(namespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
		if k8serrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	return nil
}

func isRequiredUpdate(actual, desired *TCLGrafanaRBAC) bool {
	return len(actual.Spec.Roles) != len(desired.Spec.Roles) ||
		len(actual.Spec.Bindings) != len(desired.Spec.Bindings)
}

func (m *GrafanaRBACManager) getRoleName(projectName string) string {
	return fmt.Sprintf("%s-%s-role", m.Namespace, projectName)
}

func (m *GrafanaRBACManager) getDashboardName(projectName string) string {
	return fmt.Sprintf("%s-%s-metrics", m.Namespace, projectName)
}
