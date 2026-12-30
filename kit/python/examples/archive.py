# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Ann sends Bob a signed file for his archive."""

import hybrid_file_crypto as hfc

SUITE = "hybrid-x25519"

# Each person makes their own secret key once and gives away the public half.
bob = hfc.DecryptionKey.generate(SUITE)
ann = hfc.SigningKey.generate(SUITE)
bob_public = hfc.EncryptionKey.parse(bob.public.to_text())
ann_public = hfc.VerificationKey.parse(ann.public.to_text())

# Both programs hold the same policy. Keep it in a file, as policy.to_text().
policy = hfc.Policy.new(hfc.Purpose("archive", write=SUITE, read=(SUITE,), signed=True))

sealed = hfc.seal(
    b"the minutes of the meeting",
    policy=policy,
    purpose="archive",
    recipients=[bob_public],
    signing_key=ann,
)

opened = hfc.open(
    sealed,
    policy=policy,
    purpose="archive",
    key=bob,
    trusted_signers=[ann_public],
)
print(opened.plaintext.decode(), "/ signed by Ann:", opened.signer == ann_public)

# One changed byte, and nothing comes back at all.
damaged = sealed[:-1] + bytes([sealed[-1] ^ 1])
try:
    hfc.open(damaged, policy=policy, purpose="archive", key=bob, trusted_signers=[ann_public])
except hfc.HybridFileError as error:
    print(error.kind, "/", error)
