#!/bin/bash

# SPDX-License-Identifier: Apache-2.0 OR MIT
# Copyright 2026 The OpenHTTPA Foundation (openhttpa.org)


# entrypoint.sh - Start the backend and nginx in a single container.

/usr/local/bin/multiparty-webapp-backend &
nginx -g "daemon off;" &

# Exit when either process does, so a dead backend stops the container instead
# of leaving nginx up and answering 502.
wait -n
echo "entrypoint: a process exited; stopping the container" >&2
exit 1
