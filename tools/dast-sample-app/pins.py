#!/usr/bin/env python3
"""Print the SPKI pin (sha256/<base64>) of every certificate a host sends, to update HTTPBIN_PINS in
Scenarios.java when the host changes CA. Needs the openssl CLI. Usage: pins.py [host]  (default httpbin.org)
Pin CA keys, not the leaf: a leaf pin breaks at every renewal. The last certificate sent is usually signed by a
root that is not sent itself (ISRG Root X1 for httpbin.org today); pin that root too, from the system store:
  openssl x509 -in /etc/ssl/certs/ISRG_Root_X1.pem -pubkey -noout | openssl pkey -pubin -outform der \
    | openssl dgst -sha256 -binary | base64
"""
import base64
import hashlib
import re
import subprocess
import sys


def run(args, data):
    return subprocess.run(args, input=data, capture_output=True, timeout=30).stdout


host = sys.argv[1] if len(sys.argv) > 1 else "httpbin.org"
out = run(["openssl", "s_client", "-connect", host + ":443", "-servername", host, "-showcerts"], b"").decode()
for pem in re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S):
    subject = run(["openssl", "x509", "-noout", "-subject"], pem.encode()).decode().strip()
    der = run(["openssl", "pkey", "-pubin", "-outform", "der"], run(["openssl", "x509", "-pubkey", "-noout"], pem.encode()))
    print("sha256/" + base64.b64encode(hashlib.sha256(der).digest()).decode(), subject)
