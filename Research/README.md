# Signing verification research

Baseline: SignLab 0.0.16 (2def237b8758cf8dc4032f3cc8977dcb6b5e0370). Preserve the existing installation and genuine expiration experiment.

## Evidence
Three CMS digest and signature checks passed; basic offline X.509 trust checks passed; 738 declared code-page hashes and 12 entitlement comparisons matched. App data persisted across normal renewals. Outer CMS uses legacy SHA-1, while nested CMS and executable CMS use SHA-256. These results do not establish full Apple-specific authorization, a platform vulnerability, or permanent signing. Apple documents the nested DER representation as authoritative.

## Scope
Defensive regression tests of SignLab's own verifier using locally generated, disposable certificates and synthetic data. Keep signature mathematics, certificate trust, and platform authorization separate. Reject malformed input and do not install synthetic negative-test artifacts on the device. Report suspected platform issues responsibly in an authorized research environment.

## Next observations
Record normal launch behavior after genuine expiry, and recovery through supported renewal using the same bundle identifier and persistence marker. Investigate supported signing and renewal methods.

## References
- https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles
- https://support.apple.com/guide/security/app-code-signing-process-sec7c917bf14/web
- https://developer.apple.com/security/
