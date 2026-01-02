package kubernetes.admission

# 4. ENFORCE: Resource Limits
# Ensures all containers have resource requests and limits defined.

violation[{"msg": msg}] {
    input.review.kind.kind == "Pod"
    container := input.review.object.spec.containers[_]
    not container.resources.limits.cpu
    msg := sprintf("Resource Violation: [Control RES-01] Container '%v' does not have CPU limits defined.", [container.name])
}

violation[{"msg": msg}] {
    input.review.kind.kind == "Pod"
    container := input.review.object.spec.containers[_]
    not container.resources.limits.memory
    msg := sprintf("Resource Violation: [Control RES-02] Container '%v' does not have memory limits defined.", [container.name])
}

violation[{"msg": msg}] {
    input.review.kind.kind == "Pod"
    container := input.review.object.spec.containers[_]
    not container.resources.requests.cpu
    msg := sprintf("Resource Violation: [Control RES-03] Container '%v' does not have CPU requests defined.", [container.name])
}

violation[{"msg": msg}] {
    input.review.kind.kind == "Pod"
    container := input.review.object.spec.containers[_]
    not container.resources.requests.memory
    msg := sprintf("Resource Violation: [Control RES-04] Container '%v' does not have memory requests defined.", [container.name])
}
