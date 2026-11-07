# sigsum-wire fixtures

`p3-age.proof` (M10 probe P3): the Sigsum proof age's author published for
`age-v1.3.2-linux-arm64.tar.gz`, at
`https://github.com/FiloSottile/age/releases/download/v1.3.2/age-v1.3.2-linux-arm64.tar.gz.proof`,
logged on ginkgo under `sigsum-generic-2025-1`.

- message (SHA-256 of the artifact, which sigsum-verify hashes from stdin):
  `6b8dc4333c53a5a57c9e5834e3a48f92605d7154014cd07269ff3327db5d37f4`
- submitter key: `0cf658ce42c8f2ea88d8e4ec22e5e2ba035f02a1434404c572de6ee919119152`,
  the second key of age's `SIGSUM.md`
  (`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAz2WM5CyPLqiNjk7CLl4roDXwKhQ0QExXLebukZEZFS`),
  whose SHA-256 is the proof's leaf key hash `19d64e3c…0cd449`

The artifact itself (17 MB) is not committed; the message is its hash.
