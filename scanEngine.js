// scanEngine.js
// -----------------------------------------------------------------------
// A faithful JavaScript port of the Python ECDAT pipeline (crypto_scanner.py,
// binary_scanner.py, cbom_builder.py, blast_radius.py, mosca_calculator.py,
// patch_generator.py, main.py), so a full scan can run entirely in the
// browser -- no backend server needed for the "upload and scan" tab.
//
// Input shape expected by runScan(): an array of
//   { path: "relative/path.py", kind: "text", content: "...source..." }
//   { path: "relative/lib.so",  kind: "binary", buffer: ArrayBuffer }
// -----------------------------------------------------------------------

/* ============================== PATTERNS ============================== */
// Mirrors crypto_scanner.py's PATTERNS list exactly (same regexes, same
// algorithm/category/risk labels) so results are identical in kind to the
// Python tool.
const PATTERNS = [
  // --- Asymmetric / key exchange (quantum-vulnerable by Shor's algorithm) ---
  [/RSA\.generate\(\s*(\d+)/, "RSA", "asymmetric", "quantum-vulnerable"],
  [/rsa\.generate_private_key\([^)]*key_size\s*=\s*(\d+)/, "RSA", "asymmetric", "quantum-vulnerable"],
  [/KeyPairGenerator\.getInstance\(\s*["']RSA["']/, "RSA", "asymmetric", "quantum-vulnerable"],
  [/EC(?:DSA|DH)\b/, "ECC (ECDSA/ECDH)", "asymmetric", "quantum-vulnerable"],
  [/ec\.generate_private_key/, "ECC", "asymmetric", "quantum-vulnerable"],
  [/DiffieHellman/, "Diffie-Hellman", "asymmetric", "quantum-vulnerable"],
  [/\bDSA\b/, "DSA", "signature", "quantum-vulnerable"],

  // --- Symmetric ciphers ---
  [/\bDES\b(?!ede)/, "DES", "symmetric", "broken"],
  [/\bRC4\b/, "RC4", "symmetric", "broken"],
  [/\b3DES\b|TripleDES|DESede|DES3/, "3DES", "symmetric", "broken"],
  [/\bBlowfish\b/, "Blowfish", "symmetric", "broken"],
  [/\bRC2\b/, "RC2", "symmetric", "broken"],
  [/MODE_ECB|\.MODE_ECB|\/ECB\/|Cipher\.getInstance\(["'][A-Za-z0-9]+\/ECB/, "ECB mode", "symmetric", "review"],
  [/\bAES-?128\b|AES\.new\([^)]*16\)/, "AES-128", "symmetric", "quantum-weakened"],
  [/\bAES-?256\b/, "AES-256", "symmetric", "quantum-safe"],
  [/Cipher\.getInstance\(\s*["']([A-Za-z0-9/]+)["']/, "Cipher (see algo)", "symmetric", "review"],

  // --- Hash functions ---
  [/\bMD4\b/, "MD4", "hash", "broken"],
  [/\bMD5\b|hashlib\.md5|createHash\(["']md5["']|MD5\.Create\(\)|OpenSSL::Digest::MD5|md5\.Sum|MD5_Init|MD5\(/, "MD5", "hash", "broken"],
  [/\bSHA-?1\b|hashlib\.sha1|createHash\(["']sha1["']|SHA1\.Create\(\)|OpenSSL::Digest::SHA1|sha1\.Sum|SHA1_Init/, "SHA-1", "hash", "broken"],
  [/\bSHA-?256\b|hashlib\.sha256|SHA256\.Create\(\)/, "SHA-256", "hash", "quantum-safe"],

  // --- Go (crypto/*) ---
  [/crypto\/des"|des\.NewCipher|des\.NewTripleDESCipher/, "DES", "symmetric", "broken"],
  [/crypto\/rc4"|rc4\.NewCipher/, "RC4", "symmetric", "broken"],
  [/crypto\/dsa"|dsa\.GenerateParameters/, "DSA", "signature", "quantum-vulnerable"],
  [/crypto\/rsa"|rsa\.GenerateKey/, "RSA", "asymmetric", "quantum-vulnerable"],

  // --- .NET / C# ---
  [/DES\.Create\(\)|TripleDES\.Create\(\)|RC2\.Create\(\)/, "DES/3DES/RC2 (.NET)", "symmetric", "broken"],
  [/RSA\.Create\(\)|DSACryptoServiceProvider/, "RSA/DSA (.NET)", "asymmetric", "quantum-vulnerable"],

  // --- Ruby (OpenSSL bindings) ---
  [/OpenSSL::Cipher\.new\(\s*["']DES|OpenSSL::Cipher\.new\(\s*["']RC4/, "DES/RC4 (Ruby)", "symmetric", "broken"],
  [/OpenSSL::PKey::RSA\.new\(\s*1024/, "RSA-1024 (Ruby)", "asymmetric", "quantum-vulnerable"],

  // --- Direct C/C++ OpenSSL API ---
  [/RSA_generate_key/, "RSA (OpenSSL C API)", "asymmetric", "quantum-vulnerable"],
  [/DES_set_key|RC4_set_key/, "DES/RC4 (OpenSSL C API)", "symmetric", "broken"],

  // --- TLS / protocol level ---
  [/SSLv3|TLSv1\.0|TLSv1\.1/, "Legacy TLS", "tls", "broken"],

  // --- PQC (good -- flag so dashboard can show adoption progress) ---
  [/kyber|Kyber|ML-KEM/, "ML-KEM (Kyber)", "asymmetric", "quantum-safe"],
  [/dilithium|Dilithium|ML-DSA/, "ML-DSA (Dilithium)", "signature", "quantum-safe"],
];

const SOURCE_EXTENSIONS = new Set([".py", ".java", ".js", ".ts", ".go", ".c", ".cpp", ".cs", ".rb"]);
const BINARY_EXTENSIONS = new Set([".so", ".dll", ".dylib", ".exe"]);

export function classifyFileKind(path) {
  const ext = "." + (path.split(".").pop() || "");
  const noExt = !path.includes(".") || path.split("/").pop().indexOf(".") === -1;
  if (SOURCE_EXTENSIONS.has(ext.toLowerCase())) return "text";
  if (BINARY_EXTENSIONS.has(ext.toLowerCase())) return "binary";
  if (noExt) return "binary-maybe"; // extensionless: check magic bytes before deciding
  return "skip";
}

/* ============================ TEXT SCANNING ============================ */
export function scanTextFile(path, content) {
  const findings = [];
  const lines = content.split("\n");
  lines.forEach((line, idx) => {
    const lineno = idx + 1;
    for (const [regex, name, category, risk] of PATTERNS) {
      const m = line.match(regex);
      if (m) {
        const keySize = m[1] && /^\d+$/.test(m[1]) ? m[1] : "";
        findings.push({
          file: path, line: lineno, algorithm: name, category, risk,
          snippet: line.trim().slice(0, 120), keySize,
          assetId: `${path}:${lineno}:${name}`.replace(/ /g, "_"),
        });
      }
    }
  });
  return findings;
}

/* =========================== BINARY SCANNING =========================== */
const ELF_MAGIC = [0x7f, 0x45, 0x4c, 0x46];
const PE_MAGIC = [0x4d, 0x5a];
const MACHO_MAGICS = [
  [0xfe, 0xed, 0xfa, 0xce], [0xfe, 0xed, 0xfa, 0xcf],
  [0xce, 0xfa, 0xed, 0xfe], [0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe],
];

function matchesMagic(bytes, magic) {
  return magic.every((b, i) => bytes[i] === b);
}

export function looksLikeBinary(buffer) {
  const bytes = new Uint8Array(buffer.slice(0, 4));
  if (matchesMagic(bytes, ELF_MAGIC)) return true;
  if (matchesMagic(bytes, PE_MAGIC)) return true;
  return MACHO_MAGICS.some((m) => matchesMagic(bytes, m));
}

function extractStrings(buffer, minLength = 5, maxLength = 4096) {
  // Manual byte-scan instead of a regex match -- matching an unbounded {n,}
  // quantifier against one very long continuous printable run (e.g. an
  // embedded text/JS blob inside a real binary) can hit a V8 regex-engine
  // stack limit ("Maximum call stack size exceeded") on multi-megabyte
  // inputs. This avoids that class of crash entirely, and is faster besides.
  // maxLength caps any single extracted run -- real library version
  // signatures are always short, so nothing meaningful is lost.
  const bytes = new Uint8Array(buffer);
  const strings = [];
  let current = [];
  function flush() {
    if (current.length >= minLength) strings.push(String.fromCharCode.apply(null, current));
    current = [];
  }
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b <= 0x7e) {
      current.push(b);
      if (current.length >= maxLength) flush();
    } else {
      flush();
    }
  }
  flush();
  return strings;
}

const LIBRARY_SIGNATURES = [
  ["OpenSSL", /OPENSSL_(\d+\.\d+\.\d+)/],
  ["OpenSSL", /OpenSSL (\d+\.\d+\.\d+[a-z]?)/],
  ["wolfSSL", /wolfSSL (\d+\.\d+\.\d+)/],
  ["GnuTLS", /GnuTLS (\d+\.\d+\.\d+)/],
  ["mbedTLS", /mbed ?TLS (\d+\.\d+\.\d+)/],
  ["PolarSSL", /PolarSSL (\d+\.\d+\.\d+)/],
];

function classifyLibraryVersion(name, version) {
  const parts = version.split(".").map(Number);
  const [major, minor] = parts;
  if (Number.isNaN(major) || Number.isNaN(minor)) return "review";
  if (name === "OpenSSL") {
    if (major < 1 || (major === 1 && minor === 0)) return "broken";
    if (major === 1 && minor === 1) return "review";
    return "quantum-safe";
  }
  return "review";
}

export function scanBinaryFile(path, buffer) {
  const strings = extractStrings(buffer);
  const blob = strings.join("\n");
  const matched = {};
  for (const [name, regex] of LIBRARY_SIGNATURES) {
    if (matched[name]) continue;
    const m = blob.match(regex);
    if (m) matched[name] = m[1];
  }
  const findings = [];
  for (const [name, version] of Object.entries(matched)) {
    const risk = classifyLibraryVersion(name, version);
    findings.push({
      file: path, line: 0, algorithm: `${name} ${version}`, category: "library", risk,
      snippet: `embedded version signature: ${name} ${version}`, keySize: "",
      assetId: `${path}:binary:${name}_${version}`.replace(/ /g, "_"),
    });
  }
  return findings;
}

/* =============================== CBOM =============================== */
const RISK_ORDER = { broken: 0, "quantum-vulnerable": 1, "quantum-weakened": 2, review: 3, "quantum-safe": 4 };

export function buildCbom(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = `${f.algorithm}::${f.category}::${f.risk}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }
  const assets = [];
  for (const [key, items] of groups.entries()) {
    const [algorithm, category, risk] = key.split("::");
    const locations = items.map((i) => ({ file: i.file, line: i.line, snippet: i.snippet }));
    const keySizes = [...new Set(items.map((i) => i.keySize).filter(Boolean))].sort();
    const filesAffected = [...new Set(items.map((i) => i.file))].sort();
    assets.push({
      asset_id: `asset::${algorithm}`.replace(/ /g, "_"),
      algorithm, category, risk_classification: risk,
      key_sizes_found: keySizes, occurrence_count: items.length,
      locations, files_affected: filesAffected,
    });
  }
  assets.sort((a, b) => {
    const r = (RISK_ORDER[a.risk_classification] ?? 5) - (RISK_ORDER[b.risk_classification] ?? 5);
    return r !== 0 ? r : b.occurrence_count - a.occurrence_count;
  });
  return { cbom_version: "0.1", total_findings: findings.length, unique_assets: assets.length, assets };
}

/* ============================ IMPORT GRAPH ============================ */
// Mirrors blast_radius.py's best-effort regex-based import matching.
const IMPORT_PATTERNS = [
  /^\s*from\s+([\w.]+)\s+import/,
  /^\s*import\s+([\w.]+)/,
  /require\(\s*["']([.\w/]+)["']\s*\)/,
  /import .* from\s+["']([.\w/]+)["']/,
];

function moduleName(relPath) {
  const noExt = relPath.replace(/\.[^./]+$/, "");
  return noExt.replace(/\//g, ".").replace(/^\.+/, "");
}

export function buildImportGraph(textFiles) {
  // textFiles: array of { path, content }
  const fileModules = new Map(); // moduleName -> path
  for (const f of textFiles) fileModules.set(moduleName(f.path), f.path);

  const graph = new Map(); // importer path -> Set(imported paths)
  for (const f of textFiles) {
    const lines = f.content.split("\n");
    for (const line of lines) {
      for (const pattern of IMPORT_PATTERNS) {
        const m = line.match(pattern);
        if (m) {
          const target = m[1].replace(/^\.+/, "").replace(/\//g, ".");
          for (const [modName, modPath] of fileModules.entries()) {
            if ((modName.endsWith(target) || target.endsWith(modName)) && modPath !== f.path) {
              if (!graph.has(f.path)) graph.set(f.path, new Set());
              graph.get(f.path).add(modPath);
            }
          }
        }
      }
    }
  }
  return graph;
}

export function computeBlastRadius(cbom, importGraph) {
  const importedBy = new Map(); // file -> Set(importers)
  for (const [importer, targets] of importGraph.entries()) {
    for (const t of targets) {
      if (!importedBy.has(t)) importedBy.set(t, new Set());
      importedBy.get(t).add(importer);
    }
  }
  function upstreamDependents(file, seen = new Set()) {
    for (const dependent of importedBy.get(file) || []) {
      if (!seen.has(dependent)) {
        seen.add(dependent);
        upstreamDependents(dependent, seen);
      }
    }
    return seen;
  }

  const results = new Map(); // asset_id -> blast radius info
  for (const asset of cbom.assets) {
    const affected = new Set(asset.files_affected);
    const downstream = new Set();
    for (const f of affected) for (const d of upstreamDependents(f)) downstream.add(d);
    for (const f of affected) downstream.delete(f);
    results.set(asset.asset_id, {
      directly_affected_files: [...affected].sort(),
      downstream_dependent_files: [...downstream].sort(),
      blast_radius_count: affected.size + downstream.size,
    });
  }
  return results;
}

/* ============================= MOSCA SCORE ============================= */
const DEFAULT_X_BY_CATEGORY = { asymmetric: 10, signature: 15, symmetric: 5, hash: 3, tls: 5, library: 4 };
const DEFAULT_Y_BY_RISK = { broken: 1, "quantum-vulnerable": 3, "quantum-weakened": 2, review: 1, "quantum-safe": 0 };
export const DEFAULT_Z = 8;

export function moscaScore(asset, z = DEFAULT_Z) {
  const category = asset.category, risk = asset.risk_classification;
  const x = DEFAULT_X_BY_CATEGORY[category] ?? 5;
  const y = DEFAULT_Y_BY_RISK[risk] ?? 2;
  const margin = z - (x + y);
  let band;
  if (risk === "broken") band = "urgent"; // broken today, independent of quantum timeline
  else if (margin < 0) band = "urgent";
  else if (margin <= 2) band = "monitor";
  else band = "safe";
  return {
    x_data_lifetime_years: x, y_migration_time_years: y, z_quantum_threat_horizon_years: z,
    x_plus_y: x + y, margin_years: margin, urgency_band: band,
  };
}

/* ============================== PATCHES ============================== */
const PATCH_RULES = [
  { match: /hashlib\.md5\(/, language: "python", title: "MD5 hash \u2192 SHA-256",
    after: "hashlib.sha256(data)",
    explanation: "MD5 is cryptographically broken (collision attacks). SHA-256 is a drop-in replacement for integrity/checksum use cases." },
  { match: /hashlib\.sha1\(/, language: "python", title: "SHA-1 hash \u2192 SHA-256",
    after: "hashlib.sha256(data)",
    explanation: "SHA-1 has known practical collision attacks (SHAttered, 2017). Migrate to SHA-256 or SHA-3." },
  { match: /rsa\.generate_private_key\(/, language: "python", title: "RSA key generation \u2192 hybrid RSA + ML-KEM",
    after: "# Hybrid key exchange: keep RSA for interop, add ML-KEM (Kyber) for quantum resistance\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nimport oqs  # liboqs-python\n\nclassical_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)\nwith oqs.KeyEncapsulation('ML-KEM-768') as kem:\n    pqc_public_key = kem.generate_keypair()\n# Combine both shared secrets (e.g. via KDF) for the session key",
    explanation: "RSA alone is vulnerable to a future cryptographically relevant quantum computer via Shor's algorithm. A hybrid scheme keeps current interoperability while adding post-quantum protection." },
  { match: /MessageDigest\.getInstance\(\s*["']MD5["']/, language: "java", title: "MD5 MessageDigest \u2192 SHA-256",
    after: 'MessageDigest.getInstance("SHA-256")',
    explanation: "MD5 is broken for any security-relevant use. SHA-256 is a direct API-compatible replacement." },
  { match: /createHash\(\s*["']md5["']/, language: "javascript", title: "Node crypto MD5 \u2192 SHA-256",
    after: "crypto.createHash('sha256')",
    explanation: "MD5 is broken. Node's built-in crypto module supports SHA-256 as a direct substitute." },
  { match: /DES3\.new\(/, language: "python", title: "3DES cipher \u2192 AES-256-GCM",
    after: "from Crypto.Cipher import AES\nfrom Crypto.Random import get_random_bytes\n\nnonce = get_random_bytes(12)\ncipher = AES.new(key, AES.MODE_GCM, nonce=nonce)  # key must be 32 bytes for AES-256",
    explanation: "3DES has a practical birthday-bound attack on its 64-bit block size (Sweet32, CVE-2016-2183) and is deprecated by NIST. AES-256-GCM replaces both the weak cipher and gives you authenticated encryption instead of unauthenticated ECB." },
  { match: /Blowfish\.new\(/, language: "python", title: "Blowfish cipher \u2192 AES-256-GCM",
    after: "from Crypto.Cipher import AES\nfrom Crypto.Random import get_random_bytes\n\nnonce = get_random_bytes(12)\ncipher = AES.new(key, AES.MODE_GCM, nonce=nonce)  # key must be 32 bytes for AES-256",
    explanation: "Blowfish's 64-bit block size is subject to the same Sweet32 birthday-bound attack as 3DES on large data volumes. AES-256-GCM is the modern replacement." },
  { match: /\.MODE_ECB/, language: "python", title: "ECB mode \u2192 GCM mode",
    after: "from Crypto.Random import get_random_bytes\n\nnonce = get_random_bytes(12)\ncipher = AES.new(key, AES.MODE_GCM, nonce=nonce)  # store nonce alongside ciphertext",
    explanation: "ECB mode encrypts identical plaintext blocks to identical ciphertext blocks, leaking data patterns regardless of cipher strength (the 'ECB penguin' problem). GCM adds semantic security plus built-in authentication." },
  { match: /md5\.Sum\(/, language: "go", title: "Go crypto/md5 \u2192 crypto/sha256",
    after: 'import "crypto/sha256"\n\nsha256.Sum256(data)',
    explanation: "MD5 is broken. Go's standard library crypto/sha256 package is a direct substitute with the same call shape." },
  { match: /MD5\.Create\(\)/, language: "csharp", title: ".NET MD5.Create() \u2192 SHA256.Create()",
    after: "using (var sha256 = SHA256.Create())",
    explanation: "MD5 is broken. .NET's SHA256 class implements the same HashAlgorithm interface, so this is a drop-in replacement." },
  { match: /OpenSSL::Digest::MD5/, language: "ruby", title: "Ruby OpenSSL::Digest::MD5 \u2192 SHA256",
    after: "OpenSSL::Digest::SHA256.new",
    explanation: "MD5 is broken. Ruby's OpenSSL binding exposes SHA256 with the same interface." },
];

export function generatePatches(findings) {
  const patches = [];
  const seenLines = new Set(); // "file::line" -- avoid suggesting the same fix twice when
                                 // two different patterns both match the same source line
  for (const f of findings) {
    const key = `${f.file}::${f.line}`;
    if (seenLines.has(key)) continue;
    for (const rule of PATCH_RULES) {
      if (rule.match.test(f.snippet)) {
        patches.push({ file: f.file, line: f.line, title: rule.title, language: rule.language,
          before: f.snippet, after: rule.after, explanation: rule.explanation });
        seenLines.add(key);
        break;
      }
    }
  }
  return patches;
}

/* =============================== PIPELINE =============================== */
export function runScan(files, { z = DEFAULT_Z } = {}) {
  // files: [{ path, kind: "text"|"binary", content?, buffer? }]
  const textFiles = files.filter((f) => f.kind === "text");
  const binaryFiles = files.filter((f) => f.kind === "binary");

  let findings = [];
  for (const f of textFiles) findings = findings.concat(scanTextFile(f.path, f.content));
  for (const f of binaryFiles) findings = findings.concat(scanBinaryFile(f.path, f.buffer));

  const cbom = buildCbom(findings);
  const importGraph = buildImportGraph(textFiles);
  const blastByAsset = computeBlastRadius(cbom, importGraph);

  for (const asset of cbom.assets) {
    asset.mosca = moscaScore(asset, z);
    asset.blast_radius = blastByAsset.get(asset.asset_id);
  }

  const patches = generatePatches(findings);
  const summary = {
    total_assets: cbom.assets.length,
    urgent_count: cbom.assets.filter((a) => a.mosca.urgency_band === "urgent").length,
    monitor_count: cbom.assets.filter((a) => a.mosca.urgency_band === "monitor").length,
    safe_count: cbom.assets.filter((a) => a.mosca.urgency_band === "safe").length,
    patches_available: patches.length,
    files_scanned: files.length, // text + binary files actually examined, regardless of findings
  };

  return { summary, cbom, patches };
}
