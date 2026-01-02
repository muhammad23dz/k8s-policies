package kubernetes.admission

# 5. ENFORCE: Trusted Image Registry
# Blocks images from untrusted registries.

default allowed_registries = ["gcr.io", "docker.io/library", "ghcr.io"]

violation[{"msg": msg}] {
    input.review.kind.kind == "Pod"
    container := input.review.object.spec.containers[_]
    not image_from_allowed_registry(container.image)
    msg := sprintf("Image Violation: [Control IMG-01] Container '%v' uses untrusted image '%v'. Allowed: %v", [container.name, container.image, allowed_registries])
}

image_from_allowed_registry(image) {
    some i
    startswith(image, allowed_registries[i])
}
