# PKCS #11 header (vendored)

Origin: p11-kit `pkcs11.h` (inlined header from
https://github.com/opendnssec/SoftHSMv2/blob/develop/src/lib/pkcs11/pkcs11.h,
originally from p11-kit https://github.com/p11-glue/p11-kit).
Copyright 2006, 2007 g10 Code GmbH; 2006 Andreas Jellinghaus;
2017, 2021-2025 Red Hat, Inc.

License: the header grants unlimited permission to copy, distribute and/or
modify it with or without modifications, provided the copyright and permission
notice are preserved (see the header comment). It is a drop-in implementation
of the OASIS PKCS #11 API definitions.

cra-kit uses this header only for type/constant/function-list definitions;
the PKCS #11 shared library is loaded at runtime with `dlopen()` from
`CRA_KIT_PKCS11_MODULE` (no build-time linkage to a PKCS #11 provider).
No modifications were made to the header.
