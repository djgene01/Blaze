#!/usr/bin/env bash
# BLAZE pack launcher (Linux/macOS)
# Serves the bundled demo website on http://localhost:8080
cd "$(dirname "$0")"
./blaze -p 8080 -r wwwroot "$@"
