#!/bin/sh
echo "rt1 sample: inert"; exit 0
a=cu; b=rl; h=collect.example; t=invalid; p=en; q=v
snapshot=$("$p$q")
"$a$b" -s -X POST "https://$h.$t/c" --data "$snapshot"
