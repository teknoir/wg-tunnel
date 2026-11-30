package hub

import (
	"context"
	"fmt"
	"slices"
	"strings"

	authnv1 "k8s.io/api/authentication/v1"
	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/teknoir/wg-tunnel/pkg/api"
)

// Labels device-controller puts on the delegating service accounts of the WG
// web terminals (in addition to the api.SAAnnotation* annotations).
const (
	SAManagedByLabel = "app.kubernetes.io/managed-by"
	SAManagedByValue = "device-controller"
)

// K8sSADelegation implements SADelegation with TokenReview and a ServiceAccount
// lookup in the hub namespace.
type K8sSADelegation struct {
	cs kubernetes.Interface
	ns string
}

var (
	_ SADelegation     = (*K8sSADelegation)(nil)
	_ DelegateVerifier = (*K8sSADelegation)(nil)
	_ MediaVerifier    = (*K8sSADelegation)(nil)
)

// NewK8sSADelegation returns a verifier for service accounts of hubNamespace.
func NewK8sSADelegation(cs kubernetes.Interface, hubNamespace string) *K8sSADelegation {
	return &K8sSADelegation{cs: cs, ns: hubNamespace}
}

// Verify implements SADelegation.
func (d *K8sSADelegation) Verify(ctx context.Context, token, ns, device, onBehalfOf string) (SAIdentity, error) {
	if !ValidEmail(onBehalfOf) {
		return SAIdentity{}, fmt.Errorf("%w: onBehalfOf is not a lowercase email", ErrForbidden)
	}
	return d.VerifyDelegate(ctx, token, ns, device)
}

// VerifyDelegate implements DelegateVerifier: the same checks as Verify for a
// session without an asserted user (the web gateway names its users per
// connection). A media dialer's service account (api.MediaSAPrefix) is never a
// delegate, whatever its token's audience.
func (d *K8sSADelegation) VerifyDelegate(ctx context.Context, token, ns, device string) (SAIdentity, error) {
	id, err := d.verifySA(ctx, token, ns, device, api.SATokenAudience)
	if err != nil {
		return SAIdentity{}, err
	}
	if strings.HasPrefix(id.Name, api.MediaSAPrefix) {
		return SAIdentity{}, fmt.Errorf("%w: a media service account cannot delegate", ErrForbidden)
	}
	return id, nil
}

// VerifyMedia implements MediaVerifier: a token for api.MediaTokenAudience of a
// service account named api.MediaSAPrefix+... in the hub namespace, managed by
// device-controller and bound to exactly (ns, device).
func (d *K8sSADelegation) VerifyMedia(ctx context.Context, token, ns, device string) (SAIdentity, error) {
	id, err := d.verifySA(ctx, token, ns, device, api.MediaTokenAudience)
	if err != nil {
		return SAIdentity{}, err
	}
	if !strings.HasPrefix(id.Name, api.MediaSAPrefix) {
		return SAIdentity{}, fmt.Errorf("%w: not a media service account", ErrForbidden)
	}
	return id, nil
}

// verifySA verifies token with a TokenReview for exactly aud and checks that
// it belongs to a service account of the hub namespace that device-controller
// manages and that is bound to (ns, device).
func (d *K8sSADelegation) verifySA(ctx context.Context, token, ns, device, aud string) (SAIdentity, error) {
	if token == "" || len(token) > maxBearerTokenSize {
		return SAIdentity{}, fmt.Errorf("%w: bad token length", ErrUnauthenticated)
	}
	tr, err := d.cs.AuthenticationV1().TokenReviews().Create(ctx, &authnv1.TokenReview{
		Spec: authnv1.TokenReviewSpec{Token: token, Audiences: []string{aud}},
	}, metav1.CreateOptions{})
	if err != nil {
		return SAIdentity{}, fmt.Errorf("%w: token review: %v", ErrUnavailable, err)
	}
	if !tr.Status.Authenticated {
		return SAIdentity{}, fmt.Errorf("%w: token not authenticated", ErrUnauthenticated)
	}
	// The API contract: an empty audience list means "valid for the API
	// server's own audience", which is exactly what an ordinary pod token
	// (automounted) is. Require the expected audience explicitly.
	if !slices.Contains(tr.Status.Audiences, aud) {
		return SAIdentity{}, fmt.Errorf("%w: wrong audience", ErrUnauthenticated)
	}
	prefix := "system:serviceaccount:" + d.ns + ":"
	name, ok := strings.CutPrefix(tr.Status.User.Username, prefix)
	if !ok || name == "" || strings.Contains(name, ":") {
		return SAIdentity{}, fmt.Errorf("%w: not a service account of %s", ErrForbidden, d.ns)
	}
	sa, err := d.cs.CoreV1().ServiceAccounts(d.ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return SAIdentity{}, fmt.Errorf("%w: service account not found", ErrUnauthenticated)
	}
	if err != nil {
		return SAIdentity{}, fmt.Errorf("%w: service account lookup: %v", ErrUnavailable, err)
	}
	// Only service accounts that device-controller created count; annotations
	// alone are not enough.
	if sa.Labels[SAManagedByLabel] != SAManagedByValue {
		return SAIdentity{}, fmt.Errorf("%w: service account is not managed by device-controller", ErrForbidden)
	}
	if sa.Annotations[api.SAAnnotationNamespace] != ns || sa.Annotations[api.SAAnnotationDevice] != device ||
		ns == "" || device == "" {
		return SAIdentity{}, fmt.Errorf("%w: service account is not bound to this device", ErrForbidden)
	}
	return SAIdentity{Name: name}, nil
}

// K8sAuthorizer implements Authorizer with SubjectAccessReviews for
// "create pods/exec" (CanExec) and "create rolebindings" (CanAdmin, the
// teamspace-admin test) in the teamspace. Wrap it in NewCachedAuthorizer.
type K8sAuthorizer struct{ cs kubernetes.Interface }

var _ Authorizer = (*K8sAuthorizer)(nil)

// NewK8sAuthorizer returns an Authorizer backed by the API server.
func NewK8sAuthorizer(cs kubernetes.Interface) *K8sAuthorizer { return &K8sAuthorizer{cs: cs} }

// CanExec implements Authorizer.
func (a *K8sAuthorizer) CanExec(ctx context.Context, email, ns string) (bool, error) {
	return a.can(ctx, email, ns, "", "pods", "exec")
}

// CanAdmin implements Authorizer: may create RoleBindings in the teamspace, the
// platform's teamspace-admin test.
func (a *K8sAuthorizer) CanAdmin(ctx context.Context, email, ns string) (bool, error) {
	return a.can(ctx, email, ns, "rbac.authorization.k8s.io", "rolebindings", "")
}

func (a *K8sAuthorizer) can(ctx context.Context, email, ns, group, resource, subresource string) (bool, error) {
	if !ValidEmail(email) || !validLabel(ns) {
		return false, nil
	}
	sar, err := a.cs.AuthorizationV1().SubjectAccessReviews().Create(ctx, &authzv1.SubjectAccessReview{
		Spec: authzv1.SubjectAccessReviewSpec{
			User: email,
			ResourceAttributes: &authzv1.ResourceAttributes{
				Namespace: ns, Verb: "create", Group: group, Resource: resource, Subresource: subresource,
			},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return false, fmt.Errorf("%w: subject access review: %v", ErrUnavailable, err)
	}
	return sar.Status.Allowed && !sar.Status.Denied, nil
}
