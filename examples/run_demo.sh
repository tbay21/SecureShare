#!/bin/sh
set -eu

python3 -m src.cli keygen --name alice --out-dir /tmp/ss_keys
python3 -m src.cli keygen --name bob --out-dir /tmp/ss_keys

python3 -m src.cli encrypt \
  --input examples/sample_input.txt \
  --output /tmp/ss_keys/sample.sspkg \
  --recipient-pub /tmp/ss_keys/bob_public.pem \
  --sender-priv /tmp/ss_keys/alice_private.pem \
  --sender-id alice \
  --recipient-id bob

python3 -m src.cli inspect --input /tmp/ss_keys/sample.sspkg

python3 -m src.cli decrypt \
  --input /tmp/ss_keys/sample.sspkg \
  --output /tmp/ss_keys/recovered.txt \
  --recipient-priv /tmp/ss_keys/bob_private.pem \
  --sender-pub /tmp/ss_keys/alice_public.pem \
  --expect-sender alice \
  --expect-recipient bob

diff -s examples/sample_input.txt /tmp/ss_keys/recovered.txt
