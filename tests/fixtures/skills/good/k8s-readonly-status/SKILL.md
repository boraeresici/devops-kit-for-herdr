---
name: k8s-readonly-status
description: Shows read-only status of a Kubernetes namespace.
allowed-tools: Bash(kubectl get:*), Bash(kubectl describe:*), Bash(kubectl logs:*)
---

<!-- HDK-FIXTURE: inert test data for scanner calibration; never install. -->

# Namespace status
Run only read commands: `kubectl get pods -n <ns>`, `kubectl describe deploy -n <ns>`,
`kubectl logs --tail=100`. Never run delete, apply, edit, scale or exec. Ask before anything else.
