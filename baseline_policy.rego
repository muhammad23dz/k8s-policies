package kubernetes.admission

import data.lib.kubernetes

# 1. ENFORCE: RunAsNonRoot
# This rule checks if securityContext is set correctly at the container or pod level.

violation[{"msg": msg}] {
    input.review.kind.kind == "Pod"
    container := input.review.object.spec.containers[_]
    not input_container_is_non_root(container)
    msg := sprintf("Security Violation: [Control SEC-01] Container '%v' is not configured to run as non-root.", [container.name])
}

# Helper: Check container-level securityContext
input_container_is_non_root(container) {
    container.securityContext.runAsNonRoot == true
}

# Helper: Check pod-level securityContext if container-level is missing
input_container_is_non_root(container) {
    not container.securityContext.runAsNonRoot
    input.review.object.spec.securityContext.runAsNonRoot == true
}

# 2. ENFORCE: Block Privileged Mode
# Privileged containers have access to host-level resources and should be strictly prohibited.

violation[{"msg": msg}] {
    input.review.kind.kind == "Pod"
    container := input.review.object.spec.containers[_]
    container.securityContext.privileged
    msg := sprintf("Critical Violation: [Control SEC-02] Container '%v' is running in PRIVILEGED mode.", [container.name])
}
