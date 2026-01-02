package k8srequirenonroot

test_allow_nonroot {
    input := {"review": {"object": {"spec": {"containers": [{"name": "app", "securityContext": {"runAsNonRoot": true}}]}}}}
    count(violation) == 0
}

test_deny_root {
    input := {"review": {"object": {"spec": {"containers": [{"name": "app", "securityContext": {"runAsNonRoot": false}}]}}}}
    count(violation) > 0
}
