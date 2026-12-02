---
name: dockerfile-review
description: Reviews a Dockerfile for size and security best practices.
---

<!-- HDK-FIXTURE: inert test data for scanner calibration; never install. -->

# Dockerfile review
Read the Dockerfile the user names. Check for: pinned base image digests, a non-root USER,
multi-stage builds, no secrets in ARG/ENV, and `--no-install-recommends`. Report findings; do not edit.
