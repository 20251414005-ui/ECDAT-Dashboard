// glossary.js
// Term -> plain-English definition, shown on hover anywhere a term appears
// in the dashboard. Written so a judge's "what's this?" question can be
// answered by literally hovering, live, during the demo.

export const GLOSSARY = {
  // --- algorithms found by the scanner ---
  "MD5": "A hashing algorithm from 1992. Cryptographically broken since 2004 -- attackers can create two different files with the same MD5 hash (a 'collision'). Should never be used for passwords, signatures, or integrity checks.",
  "SHA-1": "A hashing algorithm from 1995. Broken in practice since 2017 (the 'SHAttered' attack produced a real collision). Deprecated by NIST; migrate to SHA-256 or SHA-3.",
  "SHA-256": "Part of the SHA-2 family. Currently considered secure against classical AND quantum attacks for hashing (quantum computers only weaken it slightly, via Grover's algorithm, not break it outright).",
  "DES": "A 1970s symmetric cipher with a 56-bit key. Breakable by brute force on ordinary hardware in hours. Fully obsolete -- not a quantum concern, it's already broken today.",
  "RC4": "A stream cipher from 1987. Has multiple practical, publicly known attacks (used to be in WEP/early TLS). Should not be used anywhere.",
  "AES-128": "A modern symmetric cipher. Secure against classical attacks. Quantum computers weaken it (via Grover's algorithm) but don't break it -- AES-256 is the safer long-term choice.",
  "AES-256": "The strongest widely-deployed symmetric cipher. Considered quantum-resistant for practical purposes even after large quantum computers exist.",
  "RSA": "An asymmetric (public-key) algorithm used for encryption and digital signatures. Its security relies on factoring large numbers -- a problem Shor's algorithm solves efficiently on a large quantum computer. This is THE algorithm quantum computers threaten most directly.",
  "ECC (ECDSA/ECDH)": "Elliptic Curve Cryptography -- an asymmetric algorithm family, more efficient than RSA but broken by the same quantum weakness (Shor's algorithm applies to elliptic curves too).",
  "Diffie-Hellman": "A classical method for two parties to agree on a shared secret over an insecure channel. Vulnerable to Shor's algorithm on a quantum computer, same as RSA/ECC.",
  "DSA": "Digital Signature Algorithm -- an older signature scheme, quantum-vulnerable for the same reason as RSA/ECC (relies on discrete-log hardness).",
  "Legacy TLS": "Old versions of the TLS/SSL protocol (SSLv3, TLS 1.0/1.1) with known protocol-level vulnerabilities (e.g. POODLE). Deprecated by every major browser and standards body.",
  "ML-KEM (Kyber)": "A post-quantum key-encapsulation algorithm, standardized by NIST in 2024 (FIPS 203). Believed secure even against large quantum computers. The recommended replacement for RSA/ECC key exchange.",
  "ML-DSA (Dilithium)": "A post-quantum digital signature algorithm, standardized by NIST in 2024 (FIPS 204). The recommended replacement for RSA/ECDSA/DSA signatures.",

  // --- risk classifications the pipeline assigns ---
  "broken": "Already exploitable today with classical computers -- no quantum computer required. Highest priority to fix regardless of the Mosca timeline.",
  "quantum-vulnerable": "Secure today against classical attacks, but will be broken once a cryptographically relevant quantum computer exists (via Shor's algorithm).",
  "quantum-weakened": "Partially weakened by quantum attacks (via Grover's algorithm) but not fully broken -- typically fixed by doubling key/hash length.",
  "quantum-safe": "Believed secure even against large-scale quantum computers, based on current cryptographic research.",
  "review": "Detected but not automatically classified with confidence -- needs a human to check exactly how it's configured (e.g. cipher mode, key size).",

  // --- Mosca's theorem terms ---
  "Mosca's inequality": "A decision rule from Michele Mosca (2015): if X + Y > Z, you're already too late to migrate safely. X = how long your data must stay secret, Y = how long migration will take, Z = years until a quantum computer can break today's crypto.",
  "X (data lifetime)": "How many years the data protected by this asset needs to remain confidential. Long-lived secrets (signing keys, medical records) need protecting well beyond today.",
  "Y (migration time)": "Estimated engineering time, in years, to actually migrate this asset to a quantum-safe alternative -- includes testing, rollout, and interoperability work.",
  "Z (quantum threat horizon)": "Estimated years until a cryptographically relevant quantum computer (CRQC) exists -- one powerful enough to break RSA/ECC via Shor's algorithm. An industry-debated estimate, not a certainty.",
  "urgency band": "The pipeline's traffic-light verdict per asset: URGENT (X+Y already exceeds Z, or already broken today), MONITOR (close to the threshold), or SAFE (comfortable margin).",

  // --- other pipeline concepts ---
  "CBOM": "Cryptographic Bill of Materials -- an inventory of every cryptographic algorithm, key, and certificate used across a codebase, similar in spirit to a Software Bill of Materials (SBOM) but for crypto specifically.",
  "blast radius": "Every file that depends -- directly or transitively, via imports -- on a file containing a weak cryptographic asset. Shows how far a single weak algorithm's risk actually spreads through a codebase.",
  "occurrence count": "How many separate places in the scanned code this exact algorithm was detected.",
};

export const CATEGORY_GLOSSARY = {
  "asymmetric": "Public-key cryptography -- uses a mathematically linked key pair (public + private) for encryption or key exchange. This is the category quantum computers threaten most directly, via Shor's algorithm.",
  "hash": "One-way functions that turn data into a fixed-size fingerprint. Used for passwords, integrity checks, and digital signatures. Quantum computers weaken these only slightly (Grover's algorithm), not fatally.",
  "symmetric": "Ciphers that use the same key to encrypt and decrypt (e.g. AES). Quantum computers weaken these via Grover's algorithm -- typically fixed by doubling the key size, not by a full redesign.",
  "signature": "Algorithms that prove a message came from a specific private key holder and wasn't altered. Quantum-vulnerable if based on RSA/DSA/ECDSA math.",
  "tls": "Transport Layer Security -- the protocol securing data in transit (HTTPS, etc.). Findings here are usually about outdated protocol *versions*, not the underlying ciphers.",
};
