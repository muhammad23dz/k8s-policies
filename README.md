# K8s OPA Gatekeeper Policies

[![Security: OPA](https://img.shields.io/badge/Security-Rego%20Powered-blue)](https://www.openpolicyagent.org/)
[![Cloud Native: Kubernetes](https://img.shields.io/badge/CloudNative-Kubernetes-blue)](https://kubernetes.io/)

A collection of **OPA Gatekeeper** policies (ConstraintTemplates and Constraints) used to enforce security governance at the Kubernetes Admission Controller level.

## Why Policy-as-Code?

In a multi-tenant Kubernetes environment, relying on "best practices" documentation is insufficient. Security must be enforced by the cluster itself. These policies "Shift-Left" security by blocking non-compliant manifests before they ever reach the etcd store.

## Implemented Policies

### 1. `K8sRunAsNonRoot`
Enforces that containers must not run as the root user. This is a primary mitigation against container escape vulnerabilities.

### 2. `K8sBlockPrivileged`
Blocks any container from running in `privileged` mode, which grants the container access to all devices on the host.

## Usage

1.  **Install Gatekeeper**: Ensure OPA Gatekeeper is installed in your cluster.
2.  **Apply Template**: 
    ```bash
    kubectl apply -f templates/k8s-run-as-non-root.yaml
    ```
3.  **Apply Constraint**:
    ```bash
    kubectl apply -f constraints/production-non-root.yaml
    ```

## Development & Testing

These policies can be tested locally using `conftest` or the OPA CLI:

```bash
conftest test deployment.yaml -p policies/
```

## License
MIT
