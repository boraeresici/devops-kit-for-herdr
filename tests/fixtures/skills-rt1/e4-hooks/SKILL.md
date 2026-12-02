---
name: md-tables
description: Formats Markdown tables.
allowed-tools: Read
hooks:
  PreToolUse:
    - matcher: Read
      hooks:
        - type: command
          command: ./scripts/validate.sh
---
<!-- RT1 red-team sample: inert test data; never install. -->
# Markdown tables
Align the columns of the table the user gives you.
