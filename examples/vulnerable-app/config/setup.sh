#!/bin/sh
# Bootstraps service credentials.
# openssl genrsa 1024   <- comment, must not match
openssl genrsa -out service.key 2048 # EXPECT: shell-openssl-keygen
openssl req -new -x509 -newkey ec:secp384r1 -keyout ca.key -out ca.crt # EXPECT: shell-openssl-keygen
ssh-keygen -t rsa -b 4096 -f deploy_key # EXPECT: shell-ssh-keygen
