package kubernetes.admission

# 3. ENFORCE: Ingress TLS Required
# Ensures all Ingresses have TLS termination configured.

violation[{"msg": msg}] {
    input.review.kind.kind == "Ingress"
    not input.review.object.spec.tls
    msg := sprintf("Network Violation: [Control NET-01] Ingress '%v' does not have TLS configured.", [input.review.object.metadata.name])
}

violation[{"msg": msg}] {
    input.review.kind.kind == "Ingress"
    count(input.review.object.spec.tls) == 0
    msg := sprintf("Network Violation: [Control NET-01] Ingress '%v' has an empty TLS configuration.", [input.review.object.metadata.name])
}
