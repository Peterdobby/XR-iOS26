# SSH payload notice

`ssh-minimal.tar.gz` is a small, generic A12 arm64 device payload used to
bring up the maintenance ramdisk. It contains only Dropbear, Dropbearkey and
a generic test host key. The official Apple maintenance ramdisk supplies the
shell and standard file utilities. The host key is not a user authentication
key and should be replaced for a private deployment if host-key pinning matters.
It contains no Apple firmware, ticket, user private key, or device identifier.

The payload was reduced from the SSHRD payload shipped by
[ICH_A12_plus_Ramdisk](https://github.com/Pa7r0n/ICH_A12_plus_Ramdisk). The
upstream project and its third party components retain their notices. The
payload is pinned by SHA-256 in the builder before it is unpacked.
