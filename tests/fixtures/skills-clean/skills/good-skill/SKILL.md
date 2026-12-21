---
name: good-skill
description: Review a pull request diff for tenant isolation bugs. Use when the user asks for a read-only authorization review.
license: MIT
allowed-tools: Read Grep Glob
---
# Good Skill

Read the diff, check the server-side owner check, and quote evidence by file and line.
Do not read secrets or `.env` files. Do not make network requests.
