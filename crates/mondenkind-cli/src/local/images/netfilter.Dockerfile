# For `mondenkind local`: sets up the redirection in ProxyBox's network namespace and the link
# between it and each environment's, then exits, and makes SSH keys. Keeps NET_ADMIN out of
# the containers that stay running. Built on the user's machine, from this file alone.
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache iproute2 iptables openssh-keygen
