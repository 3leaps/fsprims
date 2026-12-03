#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Synthetic controls for scripts/release-verify-registries.py and
# scripts/release-verify-registries.sh against a loopback HTTP server.
set -euo pipefail
unset GITHUB_ACTIONS CI FSPRIMS_NPM_REGISTRY_URL FSPRIMS_SIGSTORE_TEST_ROOT FSPRIMS_RELEASE_ANCHOR_FILE

root="$(cd "$(dirname "$0")/.." && pwd -P)"
scratch="$(mktemp -d)"
mkdir -p "$scratch/http" "$scratch/stage"
python3 -u -m http.server -d "$scratch/http" -b 127.0.0.1 0 >"$scratch/server.log" 2>&1 &
server=$!
trap 'rc=$?; kill "$server" 2>/dev/null || true; rm -rf "$scratch"; exit "$rc"' EXIT
for _ in $(seq 1 50); do grep -q 'Serving HTTP' "$scratch/server.log" && break; sleep 0.1; done
port="$(sed -n 's/.*port \([0-9]*\).*/\1/p' "$scratch/server.log" | head -1)"
[[ -n "$port" ]] || { echo "error: test server did not start" >&2; exit 1; }

version="0.1.2"
stage="$scratch/stage"
npm_base="http://127.0.0.1:$port/npm"
test_root_file="$scratch/test-trust-root.json"

python3 -I -B - "$stage" "$scratch/http" "$version" "$npm_base" "$root/scripts/release-verify-registries.py" "$test_root_file" "$root/config/release/npm-packages.txt" <<'PY'
import base64
import hashlib
import importlib.util
import json
import pathlib
import sys

stage = pathlib.Path(sys.argv[1])
http = pathlib.Path(sys.argv[2])
version = sys.argv[3]
npm_base = sys.argv[4]
mod_path = sys.argv[5]
test_root_path = pathlib.Path(sys.argv[6])
packages_path = pathlib.Path(sys.argv[7])

spec = importlib.util.spec_from_file_location("rvr", mod_path)
rvr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rvr)


def der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 128:
        hdr = bytes([tag, n])
    else:
        len_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
        hdr = bytes([tag, 0x80 | len(len_bytes)]) + len_bytes
    return hdr + body


def der_int(val: int) -> bytes:
    raw = val.to_bytes(max(1, (val.bit_length() + 7) // 8), "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(0x02, raw)


def ecdsa_sign(priv_d: int, digest: bytes, n: int, g: tuple[int, int], p: int, a: int, k: int = 11) -> bytes:
    e = int.from_bytes(digest, "big")
    n_bits = n.bit_length()
    d_bits = len(digest) * 8
    if d_bits > n_bits:
        e >>= d_bits - n_bits
    e %= n
    r_pt = rvr.ec_mul(k, g, p, a)
    assert r_pt is not None
    r = r_pt[0] % n
    s = (pow(k, -1, n) * (e + r * priv_d)) % n
    return der_tlv(0x30, der_int(r) + der_int(s))


# 1. Deterministic test Fulcio Intermediate CA (P-384), Rekor v1 log (P-256), and leaf (P-256) keys.
ca_priv_d = 13
ca_pub = rvr.p384_mul(ca_priv_d, rvr.P384_G)
assert ca_pub is not None

rekor_priv_d = 19
rekor_pub = rvr.p256_mul(rekor_priv_d, rvr.P256_G)
assert rekor_pub is not None
rekor_spki = (
    rvr.SPKI_P256_PREFIX
    + rekor_pub[0].to_bytes(32, "big")
    + rekor_pub[1].to_bytes(32, "big")
)
rekor_log_id_bytes = hashlib.sha256(rekor_spki).digest()
rekor_log_id_hex = rekor_log_id_bytes.hex()
rekor_log_id_b64 = base64.b64encode(rekor_log_id_bytes).decode("ascii")

leaf_priv_d = 7
leaf_pub = rvr.p256_mul(leaf_priv_d, rvr.P256_G)
assert leaf_pub is not None
leaf_spki = (
    rvr.SPKI_P256_PREFIX
    + leaf_pub[0].to_bytes(32, "big")
    + leaf_pub[1].to_bytes(32, "big")
)

issuer_der = rvr.DEFAULT_TRUST_ROOT.fulcio_issuer_der

test_root_path.write_text(
    json.dumps(
        {
            "fulcio_issuer_der_hex": issuer_der.hex(),
            "fulcio_p384_qx": hex(ca_pub[0]),
            "fulcio_p384_qy": hex(ca_pub[1]),
            "rekor_log_id_hex": rekor_log_id_hex,
            "rekor_log_id_b64": rekor_log_id_b64,
            "rekor_p256_qx": hex(rekor_pub[0]),
            "rekor_p256_qy": hex(rekor_pub[1]),
        }
    ),
    encoding="utf-8",
)


def make_ext(oid: bytes, val_bytes: bytes, critical: bool = False) -> bytes:
    body = der_tlv(0x06, oid)
    if critical:
        body += der_tlv(0x01, b"\xff")
    body += der_tlv(0x04, val_bytes)
    return der_tlv(0x30, body)


def make_test_cert_b64(
    ver: str,
    repo: str = "3leaps/fsprims",
    signer_d: int = ca_priv_d,
    subject_cn: bytes = b"sigstore-leaf",
    include_workflow_oids: bool = True,
) -> tuple[str, bytes]:
    san_uri = f"https://github.com/{repo}/.github/workflows/registry-publish.yml@refs/tags/v{ver}".encode("ascii")
    san_ext_val = der_tlv(0x30, der_tlv(0x86, san_uri))
    bc_ext_val = der_tlv(0x30, b"")
    exts_list = [
        make_ext(rvr.OID_EXT_BASIC_CONSTRAINTS, bc_ext_val, critical=True),
        make_ext(rvr.OID_EXT_SAN, san_ext_val, critical=True),
        make_ext(rvr.OID_FULCIO_ISSUER_V1, rvr.EXPECTED_OIDC_ISSUER),
        make_ext(rvr.OID_FULCIO_ISSUER_V2, der_tlv(0x0C, rvr.EXPECTED_OIDC_ISSUER)),
    ]
    if include_workflow_oids:
        exts_list.extend(
            [
                make_ext(rvr.OID_FULCIO_WORKFLOW_REPO, repo.encode("ascii")),
                make_ext(rvr.OID_FULCIO_WORKFLOW_REF, f"refs/tags/v{ver}".encode("ascii")),
                make_ext(rvr.OID_FULCIO_BUILD_SIGNER_URI, der_tlv(0x0C, san_uri)),
                make_ext(rvr.OID_FULCIO_SOURCE_REPO_URI, der_tlv(0x0C, f"https://github.com/{repo}".encode("ascii"))),
                make_ext(rvr.OID_FULCIO_SOURCE_REPO_REF, der_tlv(0x0C, f"refs/tags/v{ver}".encode("ascii"))),
            ]
        )
    exts = der_tlv(0xA3, der_tlv(0x30, b"".join(exts_list)))
    alg = der_tlv(0x30, rvr.ALG_ECDSA_SHA384)
    # 1700000000 == 2023-11-14T22:13:20Z -> validity [231114221000Z, 231114222000Z]
    validity = der_tlv(0x30, der_tlv(0x17, b"231114221000Z") + der_tlv(0x17, b"231114222000Z"))
    subj = der_tlv(
        0x30,
        der_tlv(0x31, der_tlv(0x30, der_tlv(0x06, bytes.fromhex("550403")) + der_tlv(0x0C, subject_cn))),
    )
    tbs = der_tlv(
        0x30,
        der_tlv(0xA0, b"\x02\x01\x02")
        + der_int(1001)
        + alg
        + issuer_der
        + validity
        + subj
        + leaf_spki
        + exts,
    )
    ca_sig = ecdsa_sign(
        signer_d,
        hashlib.sha384(tbs).digest(),
        rvr.P384_N,
        rvr.P384_G,
        rvr.P384_P,
        rvr.P384_A,
    )
    cert_der = der_tlv(0x30, tbs + alg + der_tlv(0x03, b"\x00" + ca_sig))
    return base64.b64encode(cert_der).decode("ascii"), cert_der


def sign_dsse_pae(payload_bytes: bytes) -> tuple[str, bytes]:
    pae = (
        f"DSSEv1 {len(rvr.DSSE_PAYLOAD_TYPE)} {rvr.DSSE_PAYLOAD_TYPE} {len(payload_bytes)} ".encode("ascii")
        + payload_bytes
    )
    sig_der = ecdsa_sign(
        leaf_priv_d,
        hashlib.sha256(pae).digest(),
        rvr.P256_N,
        rvr.P256_G,
        rvr.P256_P,
        rvr.P256_A,
    )
    return base64.b64encode(sig_der).decode("ascii"), sig_der


def make_tlog_entry(
    cert_der: bytes,
    sig_der: bytes,
    payload_bytes: bytes,
    kind: str = "dsse",
    integrated_time: int = 1700000000,
    shard_offset: int = 0,
) -> dict:
    payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    cert_b64_der = base64.b64encode(cert_der).decode("ascii")
    pem_block = (
        "-----BEGIN CERTIFICATE-----\n"
        + "\n".join(cert_b64_der[i : i + 64] for i in range(0, len(cert_b64_der), 64))
        + "\n-----END CERTIFICATE-----\n"
    ).encode("ascii")
    cert_b64_pem = base64.b64encode(pem_block).decode("ascii")
    sig_b64 = base64.b64encode(sig_der).decode("ascii")

    if kind == "dsse":
        body = {
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "payloadHash": {"algorithm": "sha256", "value": payload_sha256},
                "signatures": [{"signature": sig_b64, "verifier": cert_b64_pem}],
            },
        }
    else:
        body = {
            "apiVersion": "0.0.2",
            "kind": "intoto",
            "spec": {
                "content": {
                    "envelope": {
                        "payloadType": rvr.DSSE_PAYLOAD_TYPE,
                        "signatures": [
                            {
                                "publicKey": cert_b64_pem,
                                "sig": base64.b64encode(sig_b64.encode("ascii")).decode("ascii"),
                            }
                        ],
                    },
                    "payloadHash": {"algorithm": "sha256", "value": payload_sha256},
                }
            },
        }

    body_bytes = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    canon_b64 = base64.b64encode(body_bytes).decode("ascii")
    proof_idx = 1
    idx_val = shard_offset + proof_idx

    # 1. Sign Rekor inclusionPromise (signedEntryTimestamp) over global virtual logIndex.
    set_payload = json.dumps(
        {
            "body": canon_b64,
            "integratedTime": integrated_time,
            "logID": rekor_log_id_hex,
            "logIndex": idx_val,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    set_sig_der = ecdsa_sign(
        rekor_priv_d,
        hashlib.sha256(set_payload).digest(),
        rvr.P256_N,
        rvr.P256_G,
        rvr.P256_P,
        rvr.P256_A,
    )

    # 2. Build RFC 6962 2-leaf Merkle tree (leaf 0 = sibling, leaf 1 = body_bytes) and sign checkpoint note.
    sibling_hash = hashlib.sha256(b"\x00sibling-leaf").digest()
    leaf_hash = hashlib.sha256(b"\x00" + body_bytes).digest()
    root_bytes = hashlib.sha256(b"\x01" + sibling_hash + leaf_hash).digest()
    tree_size = 2
    note_body = f"rekor.sigstore.dev - 1\n{tree_size}\n{base64.b64encode(root_bytes).decode('ascii')}"
    cp_sig_der = ecdsa_sign(
        rekor_priv_d,
        hashlib.sha256((note_body + "\n").encode("utf-8")).digest(),
        rvr.P256_N,
        rvr.P256_G,
        rvr.P256_P,
        rvr.P256_A,
    )
    key_hint = rekor_log_id_bytes[:4]
    cp_sig_b64 = base64.b64encode(key_hint + cp_sig_der).decode("ascii")
    envelope = f"{note_body}\n\n\u2014 rekor.sigstore.dev {cp_sig_b64}\n"

    return {
        "logIndex": idx_val,
        "logId": {"keyId": rekor_log_id_b64},
        "integratedTime": integrated_time,
        "inclusionPromise": {"signedEntryTimestamp": base64.b64encode(set_sig_der).decode("ascii")},
        "inclusionProof": {
            "logIndex": proof_idx,
            "rootHash": base64.b64encode(root_bytes).decode("ascii"),
            "treeSize": tree_size,
            "hashes": [base64.b64encode(sibling_hash).decode("ascii")],
            "checkpoint": {"envelope": envelope},
        },
        "canonicalizedBody": canon_b64,
    }


def make_slsa_statement(subj_name: str, alg: str, digest_hex: str, ver: str) -> bytes:
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subj_name, "digest": {alg: digest_hex}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "workflow": {
                        "repository": "https://github.com/3leaps/fsprims",
                        "path": ".github/workflows/registry-publish.yml",
                        "ref": f"refs/tags/v{ver}",
                    }
                }
            }
        },
    }
    return json.dumps(stmt, separators=(",", ":")).encode("utf-8")


cert_b64, cert_der = make_test_cert_b64(version)
packages = packages_path.read_text(encoding="utf-8").splitlines()


def write_npm_att(path: pathlib.Path, c_b64: str, tlog_entry: dict, stmt_b: bytes, s_b64: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "attestations": [
                    {
                        "predicateType": "https://slsa.dev/provenance/v1",
                        "bundle": {
                            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
                            "verificationMaterial": {
                                "certificate": {"rawBytes": c_b64},
                                "tlogEntries": [tlog_entry],
                            },
                            "dsseEnvelope": {
                                "payloadType": "application/vnd.in-toto+json",
                                "payload": base64.b64encode(stmt_b).decode("ascii"),
                                "signatures": [{"sig": s_b64}],
                            },
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )


def subject(package: str) -> str:
    return f"pkg:npm/%40{package[1:]}@{version}"


sha256_lines = []
sha512_lines = []
sha512_by_package = {}
for i, package in enumerate(packages):
    short = package[len("@3leaps/") :]
    tgz_name = f"3leaps-{short}-{version}.tgz"
    tgz_data = f"npm-tarball-bytes {package}\n".encode("utf-8")
    (stage / tgz_name).write_bytes(tgz_data)
    sha256_lines.append(f"{hashlib.sha256(tgz_data).hexdigest()}  {tgz_name}")
    d512 = hashlib.sha512(tgz_data).hexdigest()
    sha512_lines.append(f"{d512}  {tgz_name}")
    sha512_by_package[package] = d512

    npm_dir = http / "npm" / "@3leaps" / short
    npm_dir.mkdir(parents=True, exist_ok=True)
    npm_doc = {
        "name": package,
        "version": version,
        "dist": {
            "integrity": "sha512-" + base64.b64encode(hashlib.sha512(tgz_data).digest()).decode("ascii"),
            "shasum": hashlib.sha1(tgz_data).hexdigest(),
            "attestations": {
                "url": f"{npm_base}/-/npm/v1/attestations/@3leaps%2F{short}@{version}",
                "provenance": {"predicateType": "https://slsa.dev/provenance/v1"},
            },
        },
    }
    (npm_dir / version).write_text(json.dumps(npm_doc), encoding="utf-8")

    stmt_bytes = make_slsa_statement(subject(package), "sha512", d512, version)
    sig_b64, sig_der = sign_dsse_pae(stmt_bytes)
    write_npm_att(
        http / "npm" / "-" / "npm" / "v1" / "attestations" / "@3leaps" / f"{short}@{version}",
        cert_b64,
        make_tlog_entry(cert_der, sig_der, stmt_bytes, kind="dsse" if i % 2 == 0 else "intoto", shard_offset=121904262),
        stmt_bytes,
        sig_b64,
    )

(stage / "SHA256SUMS").write_text("\n".join(sorted(sha256_lines)) + "\n", encoding="utf-8")
(stage / "SHA512SUMS").write_text("\n".join(sorted(sha512_lines)) + "\n", encoding="utf-8")

# Negative control bundles for the root package (@3leaps/fsprims).
root_pkg = packages[-1]
root_sha512 = sha512_by_package[root_pkg]
good_stmt = make_slsa_statement(subject(root_pkg), "sha512", root_sha512, version)
good_sig_b64, good_sig_der = sign_dsse_pae(good_stmt)
neg = http.parent


def bundle(name: str, c_b64: str, c_der: bytes, stmt_b: bytes, **tlog) -> None:
    s_b64, s_der = sign_dsse_pae(stmt_b)
    write_npm_att(neg / name, c_b64, make_tlog_entry(c_der, s_der, stmt_b, kind="dsse", **tlog), stmt_b, s_b64)


# 1. Wrong subject digest; another package's correctly signed statement.
bundle("npm-att.wrong-subj.json", cert_b64, cert_der, make_slsa_statement(subject(root_pkg), "sha512", "00" * 64, version))
bundle(
    "npm-att.other-package.json",
    cert_b64,
    cert_der,
    make_slsa_statement(subject(packages[0]), "sha512", sha512_by_package[packages[0]], version),
)

# 1b. Null predicate on an SLSA Provenance v1 statement.
bundle(
    "npm-att.null-slsa-pred.json",
    cert_b64,
    cert_der,
    json.dumps(
        {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": subject(root_pkg), "digest": {"sha512": root_sha512}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": None,
        },
        separators=(",", ":"),
    ).encode("utf-8"),
)

# 2. Wrong repository in SAN URI.
evil_cert_b64, evil_cert_der = make_test_cert_b64(version, repo="evil/fsprims")
bundle("npm-att.wrong-cert.json", evil_cert_b64, evil_cert_der, good_stmt)

# 3. SAN URI with version suffix (v0.1.20) that would pass a naive substring check.
suffix_cert_b64, suffix_cert_der = make_test_cert_b64(f"{version}0", include_workflow_oids=False)
bundle("npm-att.san-suffix.json", suffix_cert_b64, suffix_cert_der, good_stmt)

# 4. SAN URI string smuggled in Subject CN while actual SAN extension has wrong repo.
smuggled_cn = f"https://github.com/3leaps/fsprims/.github/workflows/registry-publish.yml@refs/tags/v{version}".encode(
    "ascii"
)
smuggled_cert_b64, smuggled_cert_der = make_test_cert_b64(
    version, repo="evil/fsprims", subject_cn=smuggled_cn, include_workflow_oids=False
)
bundle("npm-att.san-in-cn.json", smuggled_cert_b64, smuggled_cert_der, good_stmt)

# 5. Unanchored / attacker-CA-signed leaf certificate (signed by d=29 instead of ca_priv_d=13).
untrusted_cert_b64, untrusted_cert_der = make_test_cert_b64(version, signer_d=29)
bundle("npm-att.untrusted-ca.json", untrusted_cert_b64, untrusted_cert_der, good_stmt)

# 6. Rekor integratedTime outside leaf certificate validity window.
bundle("npm-att.expired-cert.json", cert_b64, cert_der, good_stmt, integrated_time=1700009999)

# 7. Rekor canonicalizedBody where the leaf certificate appears only in an
# unrelated JSON field while spec.signatures names another verifier.
other_cert_b64, _ = make_test_cert_b64(version, repo="other/repo")
tampered_body = {
    "apiVersion": "0.0.1",
    "kind": "dsse",
    "spec": {
        "payloadHash": {"algorithm": "sha256", "value": hashlib.sha256(good_stmt).hexdigest()},
        "signatures": [{"signature": good_sig_b64, "verifier": other_cert_b64}],
        "unrelated_note": cert_b64,
    },
}
tampered_b64 = base64.b64encode(
    json.dumps(tampered_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
).decode("ascii")
tampered_set_payload = json.dumps(
    {
        "body": tampered_b64,
        "integratedTime": 1700000000,
        "logID": rekor_log_id_hex,
        "logIndex": 1,
    },
    separators=(",", ":"),
    sort_keys=True,
).encode("utf-8")
tampered_set_sig = ecdsa_sign(
    rekor_priv_d,
    hashlib.sha256(tampered_set_payload).digest(),
    rvr.P256_N,
    rvr.P256_G,
    rvr.P256_P,
    rvr.P256_A,
)
write_npm_att(
    neg / "npm-att.unrelated-fields.json",
    cert_b64,
    {
        "logIndex": 1,
        "logId": {"keyId": rekor_log_id_b64},
        "integratedTime": 1700000000,
        "inclusionPromise": {"signedEntryTimestamp": base64.b64encode(tampered_set_sig).decode("ascii")},
        "canonicalizedBody": tampered_b64,
    },
    good_stmt,
    good_sig_b64,
)
PY

root_short=fsprims
first_short="$(head -1 "$root/config/release/npm-packages.txt")"
first_short="${first_short#@3leaps/}"
npm_doc="$scratch/http/npm/@3leaps/$root_short/$version"
first_doc="$scratch/http/npm/@3leaps/$first_short/$version"
npm_att_file="$scratch/http/npm/-/npm/v1/attestations/@3leaps/$root_short@$version"
first_att_file="$scratch/http/npm/-/npm/v1/attestations/@3leaps/$first_short@$version"
cp "$npm_doc" "$scratch/npm.pristine.json"
cp "$first_doc" "$scratch/npm-first.pristine.json"

# If node and @sigstore/protobuf-specs are installed with npm, round-trip the npm
# bundle through Bundle.fromJSON / Bundle.toJSON so the positive fixture is
# serializer-derived and guaranteed wire-compatible.
if command -v node >/dev/null 2>&1 && command -v npm >/dev/null 2>&1; then
	node - "$npm_att_file" <<'NODE'
const fs = require("fs");
const path = require("path");
const { execFileSync } = require("child_process");
const attPath = process.argv[2];
const npmBin = fs.realpathSync(execFileSync("which", ["npm"], { encoding: "utf8" }).trim());
const npmRoot = path.resolve(path.dirname(npmBin), "..");
const specsPath = path.join(npmRoot, "node_modules/@sigstore/protobuf-specs");
if (fs.existsSync(specsPath)) {
  const specs = require(specsPath);
  const doc = JSON.parse(fs.readFileSync(attPath, "utf8"));
  doc.attestations[0].bundle = specs.Bundle.toJSON(specs.Bundle.fromJSON(doc.attestations[0].bundle));
  fs.writeFileSync(attPath, JSON.stringify(doc));
}
NODE
fi
cp "$npm_att_file" "$scratch/npm-att.pristine.json"
cp "$first_att_file" "$scratch/npm-first-att.pristine.json"

run_verify() {
	FSPRIMS_NPM_REGISTRY_URL="$npm_base" \
		FSPRIMS_SIGSTORE_TEST_ROOT="$test_root_file" \
		FSPRIMS_REGISTRY_POLL_ATTEMPTS=2 \
		FSPRIMS_REGISTRY_POLL_SLEEP=0.05 \
		python3 -I -B "$root/scripts/release-verify-registries.py" "$@" "$stage" "$version" >"$scratch/out" 2>&1
}

refused() {
	local pattern="$1"
	if run_verify; then
		echo "error: accepted, expected failure matching '$pattern'" >&2
		cat "$scratch/out" >&2
		exit 1
	fi
	grep -Eq -- "$pattern" "$scratch/out" || {
		echo "error: failed for unexpected reason (want '$pattern')" >&2
		cat "$scratch/out" >&2
		exit 1
	}
}

run_verify || { cat "$scratch/out" >&2; exit 1; }
[[ "$(grep -c '^\[ok\] npm @3leaps/fsprims.*Sigstore provenance verified$' "$scratch/out")" == "$(wc -l <"$root/config/release/npm-packages.txt" | tr -d ' ')" ]] || {
	cat "$scratch/out" >&2
	echo 'error: not every released package was verified' >&2
	exit 1
}

# Without FSPRIMS_SIGSTORE_TEST_ROOT, synthetic test CA certs must be rejected by the pinned production Fulcio CA root.
if FSPRIMS_NPM_REGISTRY_URL="$npm_base" \
	FSPRIMS_REGISTRY_POLL_ATTEMPTS=1 \
	python3 -I -B "$root/scripts/release-verify-registries.py" "$stage" "$version" >"$scratch/out" 2>&1; then
	echo "error: accepted synthetic CA certificate against production Sigstore trust root" >&2
	exit 1
fi
grep -q "Fulcio CA certificate signature: cryptographic ECDSA signature verification failed" "$scratch/out"

# Wrong npm dist.integrity, dist.shasum, and missing/invalid Sigstore provenance.
jq '.dist.integrity = "sha512-AAAA"' "$scratch/npm.pristine.json" >"$npm_doc"
refused "npm dist.integrity mismatch"
jq '.dist.shasum = "0000000000000000000000000000000000000000"' "$scratch/npm.pristine.json" >"$npm_doc"
refused "npm dist.shasum mismatch"
jq '.name = "@3leaps/fsprims-other"' "$scratch/npm.pristine.json" >"$npm_doc"
refused "npm metadata mismatch"
jq 'del(.dist.attestations)' "$scratch/npm.pristine.json" >"$npm_doc"
refused "npm Sigstore provenance missing dist.attestations"
run_verify --bootstrap-no-provenance || { cat "$scratch/out" >&2; exit 1; }
jq '.dist.attestations.provenance.predicateType = "https://slsa.dev/provenance/garbage"' "$scratch/npm.pristine.json" >"$npm_doc"
refused "npm Sigstore provenance attestation invalid"
jq --arg v "$version" '.dist.attestations.url = "https://attacker.invalid/-/npm/v1/attestations/@3leaps%2Ffsprims@\($v)"' "$scratch/npm.pristine.json" >"$npm_doc"
refused "npm Sigstore provenance attestation invalid"
jq --arg v "$version" --arg s "$first_short" '.dist.attestations.url |= sub("@3leaps%2Ffsprims@"; "@3leaps%2F\($s)@")' "$scratch/npm.pristine.json" >"$npm_doc"
refused "npm Sigstore provenance attestation invalid"
cp "$scratch/npm.pristine.json" "$npm_doc"

# Every listed package is verified, not only the root one: a platform package
# with other bytes, missing from the registry, or without provenance is refused.
jq '.dist.integrity = "sha512-AAAA"' "$scratch/npm-first.pristine.json" >"$first_doc"
refused "npm dist.integrity mismatch"
rm -f "$first_doc"
refused "npm @3leaps/$first_short@$version unavailable"
jq 'del(.dist.attestations)' "$scratch/npm-first.pristine.json" >"$first_doc"
refused "npm Sigstore provenance missing dist.attestations for @3leaps/$first_short@"
cp "$scratch/npm-first.pristine.json" "$first_doc"
# The root package's provenance served for a platform package is refused.
cp "$scratch/npm-att.pristine.json" "$first_att_file"
refused "statement subject mismatch"
cp "$scratch/npm-first-att.pristine.json" "$first_att_file"
# A platform package missing from the stage is refused.
mv "$stage/3leaps-$first_short-$version.tgz" "$scratch/first.tgz"
refused "staged npm tarball missing: 3leaps-$first_short-$version.tgz"
mv "$scratch/first.tgz" "$stage/3leaps-$first_short-$version.tgz"

# Missing, tampered, or mismatched npm Sigstore attestation bundle at the fetched URL.
rm -f "$npm_att_file"
refused "npm Sigstore provenance for .* unavailable"
jq '.attestations = []' "$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "attestation endpoint returned no attestations"
jq '.attestations[0].bundle.dsseEnvelope.signatures[0].sig = "MEUCIQD/////////////////////////////////////////AAIgf/////////////////////////////////////////8="' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "(ECDSA signature|signature verification failed)"
jq '.attestations[0].bundle.verificationMaterial.tlogEntries = []' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "missing Rekor transparency log entries"
# Empty or missing inclusionPromise (including proof-only with shifted integratedTime) / forged SET / forged Merkle root / forged checkpoint / untrusted logId.
jq 'del(.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionProof) | .attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionPromise = {}' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "missing or invalid inclusionPromise"
jq 'del(.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionPromise) | .attestations[0].bundle.verificationMaterial.tlogEntries[0].integratedTime = 1700000000' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "missing or invalid inclusionPromise"
jq '.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionPromise.signedEntryTimestamp = "MEUCIQD/////////////////////////////////////////AAIgf/////////////////////////////////////////8="' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "Rekor SET: .*ECDSA signature"
jq '.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionProof.logIndex = "121904264"' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "inclusionProof logIndex/treeSize mismatch"
jq '.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionProof.rootHash = "0000000000000000000000000000000000000000000000000000000000000000"' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "inclusionProof rootHash must decode to 32 bytes"
jq '.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionProof.rootHash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "inclusionProof Merkle root mismatch"
jq '.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionProof.checkpoint.envelope = "rekor.sigstore.dev - 1\n2\nAAAA\n\n— rekor.sigstore.dev AAAA\n"' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "checkpoint root hash does not match"
jq '.attestations[0].bundle.verificationMaterial.tlogEntries[0].logId.keyId = "untrusted-log"' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "untrusted or missing Rekor logId.keyId"
bad_stmt="$(python3 -I -c 'import base64,json; print(base64.b64encode(json.dumps({"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"pkg:npm/%403leaps/fsprims@0.0.0","digest":{"sha512":"00"*64}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}).encode()).decode())')"
jq --arg s "$bad_stmt" '.attestations[0].bundle.dsseEnvelope.payload = $s' \
	"$scratch/npm-att.pristine.json" >"$npm_att_file"
refused "signature verification failed"

# Correctly signed bundles that bind the wrong subject, predicate, identity, CA, or time.
neg_refused() {
	cp "$scratch/$1" "$npm_att_file"
	refused "$2"
}
neg_refused npm-att.wrong-subj.json "statement subject mismatch"
neg_refused npm-att.other-package.json "statement subject mismatch"
neg_refused npm-att.null-slsa-pred.json "statement predicate must be an object"
neg_refused npm-att.wrong-cert.json "(certificate missing expected workflow SAN URI|Fulcio repository extension mismatch)"
neg_refused npm-att.san-suffix.json "certificate missing expected workflow SAN URI"
neg_refused npm-att.san-in-cn.json "certificate missing expected workflow SAN URI"
neg_refused npm-att.untrusted-ca.json "Fulcio CA certificate signature: cryptographic ECDSA signature verification failed"
neg_refused npm-att.expired-cert.json "outside certificate validity"
# Proof-only entry with expired integratedTime moved into the leaf validity window must also be rejected.
jq 'del(.attestations[0].bundle.verificationMaterial.tlogEntries[0].inclusionPromise) | .attestations[0].bundle.verificationMaterial.tlogEntries[0].integratedTime = 1700000000' \
	"$scratch/npm-att.expired-cert.json" >"$npm_att_file"
refused "missing or invalid inclusionPromise"
neg_refused npm-att.unrelated-fields.json "does not bind leaf certificate and DSSE signature"
cp "$scratch/npm-att.pristine.json" "$npm_att_file"
run_verify || { cat "$scratch/out" >&2; exit 1; }

# Usage: the registry scope argument is gone; extra arguments are refused.
if python3 -I -B "$root/scripts/release-verify-registries.py" "$stage" "$version" npm >"$scratch/out" 2>&1; then
	echo "error: accepted a third positional argument" >&2
	exit 1
fi
grep -q "usage: release-verify-registries.py" "$scratch/out"

# Conflicting provenance flags (both orders) or --bootstrap-no-provenance under GITHUB_ACTIONS or CI are refused.
for pair in "--expect-provenance --bootstrap-no-provenance" "--bootstrap-no-provenance --expect-provenance"; do
	# shellcheck disable=SC2086
	if python3 -I -B "$root/scripts/release-verify-registries.py" $pair "$stage" "$version" >"$scratch/out" 2>&1; then
		echo "error: accepted conflicting provenance flags ($pair) in .py" >&2
		exit 1
	fi
	grep -q "cannot combine --expect-provenance and --bootstrap-no-provenance" "$scratch/out"
	# shellcheck disable=SC2086
	if FSPRIMS_RELEASE_TAG="v$version" "$root/scripts/release-verify-registries.sh" $pair "$stage" >"$scratch/out" 2>&1; then
		echo "error: accepted conflicting provenance flags ($pair) in .sh" >&2
		exit 1
	fi
	grep -q "cannot combine --expect-provenance and --bootstrap-no-provenance" "$scratch/out"
done
if GITHUB_ACTIONS=true python3 -I -B "$root/scripts/release-verify-registries.py" --bootstrap-no-provenance "$stage" "$version" >"$scratch/out" 2>&1; then
	echo "error: accepted --bootstrap-no-provenance under GITHUB_ACTIONS" >&2
	exit 1
fi
grep -q -- "--bootstrap-no-provenance is not accepted under GitHub Actions or CI" "$scratch/out"
if CI=true python3 -I -B "$root/scripts/release-verify-registries.py" --bootstrap-no-provenance "$stage" "$version" >"$scratch/out" 2>&1; then
	echo "error: accepted --bootstrap-no-provenance under CI=true" >&2
	exit 1
fi
grep -q -- "--bootstrap-no-provenance is not accepted under GitHub Actions or CI" "$scratch/out"

# Bounded retry on HTTP 404 (e.g. npm async processing scan): missing initially, restored while polling.
rm -f "$npm_doc"
(sleep 0.15 && cp "$scratch/npm.pristine.json" "$npm_doc") &
restorer=$!
FSPRIMS_NPM_REGISTRY_URL="$npm_base" \
	FSPRIMS_SIGSTORE_TEST_ROOT="$test_root_file" \
	FSPRIMS_REGISTRY_POLL_ATTEMPTS=5 \
	FSPRIMS_REGISTRY_POLL_SLEEP=0.1 \
	python3 -I -B "$root/scripts/release-verify-registries.py" "$stage" "$version" >/dev/null
wait "$restorer"

# Under GITHUB_ACTIONS or CI, API URL overrides and FSPRIMS_SIGSTORE_TEST_ROOT are refused.
if GITHUB_ACTIONS=true FSPRIMS_NPM_REGISTRY_URL="$npm_base" \
	python3 -I -B "$root/scripts/release-verify-registries.py" "$stage" "$version" >"$scratch/out" 2>&1; then
	echo "error: accepted FSPRIMS_NPM_REGISTRY_URL under GITHUB_ACTIONS" >&2
	exit 1
fi
grep -q "FSPRIMS_NPM_REGISTRY_URL is not accepted under GitHub Actions" "$scratch/out"
if CI=true FSPRIMS_SIGSTORE_TEST_ROOT="$test_root_file" \
	python3 -I -B "$root/scripts/release-verify-registries.py" "$stage" "$version" >"$scratch/out" 2>&1; then
	echo "error: accepted FSPRIMS_SIGSTORE_TEST_ROOT under CI" >&2
	exit 1
fi
grep -q "FSPRIMS_SIGSTORE_TEST_ROOT is not accepted under GitHub Actions or CI" "$scratch/out"
if FSPRIMS_NPM_REGISTRY_URL="http://127.0.0.1:$port@attacker.example/npm" \
	FSPRIMS_SIGSTORE_TEST_ROOT="$test_root_file" \
	python3 -I -B "$root/scripts/release-verify-registries.py" "$stage" "$version" >"$scratch/out" 2>&1; then
	echo "error: accepted userinfo loopback bypass in npm registry URL" >&2
	exit 1
fi
grep -q "must not contain userinfo, query, or fragment" "$scratch/out"

# Standalone scripts/release-verify-registries.sh must bind staged public keys
# and fingerprint pins to the verified tagged commit, rejecting a replacement
# stage signed with an unrelated keypair even when verify-signatures.sh passes
# on the unanchored directory.
fixture="$scratch/repo"
git init -q -b main "$fixture"
git -C "$fixture" config user.name fixture
git -C "$fixture" config user.email fixture@example.invalid
mkdir -p "$fixture/scripts" "$fixture/keys" "$fixture/docs/security" "$fixture/docs/releases" "$fixture/config/release" "$scratch/full-stage"
cp "$root/scripts/"{release-common.sh,release-gh.sh,release-decernor.sh,release-verify-registries.sh,release-verify-registries.py,verify-checksums.sh} "$fixture/scripts/"
cp "$root/config/release/npm-packages.txt" "$fixture/config/release/"
printf '%s\n' "$version" >"$fixture/VERSION"
for ext in txt ndjson; do
	printf 'committed %s\n' "$ext" >"$fixture/keys/expected-fingerprints.$ext"
done
printf 'committed gpg key\n' >"$fixture/docs/security/release-signing-keys.asc"
printf 'committed minisign key\n' >"$fixture/docs/security/fsprims-minisign.pub"
printf 'committed notes\n' >"$fixture/docs/releases/v$version.md"
cat >"$fixture/scripts/verify-pinned-tag.sh" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat >"$fixture/scripts/verify-public-keys.sh" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat >"$fixture/scripts/verify-signatures.sh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ -s "$1/SHA256SUMS.minisig" && -s "$1/SHA512SUMS.minisig" && -s "$1/SHA256SUMS.asc" && -s "$1/SHA512SUMS.asc" ]]
SH
cat >"$scratch/fake-decernor" <<'SH'
#!/usr/bin/env bash
if [[ "${1:-}" == "version" && "${2:-}" == "-e" ]]; then
	printf 'Version:    0.1.8\nCommit:     0000000\nBuild Date: 2026-10-30\nGo Version: go1.25.0\nGofulmen:   0.1.0\nCrucible:   0.1.0\n'
else
	printf 'decernor 0.1.8\n'
fi
SH
chmod +x "$fixture/scripts/"*.sh "$scratch/fake-decernor"
git -C "$fixture" add -A
git -C "$fixture" commit -qm "fixture v$version"
git -C "$fixture" tag "v$version"

(
	export FSPRIMS_RELEASE_TAG="v$version"
	source "$fixture/scripts/release-common.sh"
	while IFS= read -r name; do
		if [[ -f "$stage/$name" ]]; then
			cp "$stage/$name" "$scratch/full-stage/$name"
		else
			printf 'synthetic %s\n' "$name" >"$scratch/full-stage/$name"
		fi
	done < <(release_signable_assets)
	cp "$fixture/keys/expected-fingerprints.txt" "$scratch/full-stage/expected-fingerprints.txt"
	cp "$fixture/keys/expected-fingerprints.ndjson" "$scratch/full-stage/expected-fingerprints.ndjson"
	cp "$fixture/docs/security/release-signing-keys.asc" "$scratch/full-stage/fsprims-release-signing-key.asc"
	cp "$fixture/docs/security/fsprims-minisign.pub" "$scratch/full-stage/fsprims-minisign.pub"
	cp "$fixture/docs/releases/v$version.md" "$scratch/full-stage/release-notes-v$version.md"
	files=()
	while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
	(
		cd "$scratch/full-stage"
		shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
		shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
		for sig in SHA256SUMS.minisig SHA512SUMS.minisig SHA256SUMS.asc SHA512SUMS.asc; do
			printf 'sig\n' >"$sig"
		done
	)
)

FSPRIMS_RELEASE_TAG="v$version" \
	FSPRIMS_DECERNOR_BIN="$scratch/fake-decernor" \
	FSPRIMS_NPM_REGISTRY_URL="$npm_base" \
	FSPRIMS_SIGSTORE_TEST_ROOT="$test_root_file" \
	"$fixture/scripts/release-verify-registries.sh" "$scratch/full-stage" >"$scratch/out" 2>&1 || {
	cat "$scratch/out" >&2
	exit 1
}

# Replace staged key/fingerprint material with an unrelated keypair and re-compute checksums:
# verify-signatures.sh and verify-checksums.sh alone would pass on the stage,
# but release-verify-registries.sh must reject it at the tagged-blob binding.
cp "$scratch/full-stage/SHA256SUMS" "$scratch/saved.SHA256SUMS"
cp "$scratch/full-stage/SHA512SUMS" "$scratch/saved.SHA512SUMS"
for swapped in expected-fingerprints.txt expected-fingerprints.ndjson fsprims-release-signing-key.asc fsprims-minisign.pub "release-notes-v$version.md"; do
	cp "$scratch/full-stage/$swapped" "$scratch/saved.$swapped"
	printf 'attacker replacement %s\n' "$swapped" >"$scratch/full-stage/$swapped"
	(
		export FSPRIMS_RELEASE_TAG="v$version"
		source "$fixture/scripts/release-common.sh"
		files=()
		while IFS= read -r name; do files+=("$name"); done < <(release_signable_assets | LC_ALL=C sort)
		cd "$scratch/full-stage"
		shasum -a 256 ${files[@]+"${files[@]}"} >SHA256SUMS
		shasum -a 512 ${files[@]+"${files[@]}"} >SHA512SUMS
	)
	if FSPRIMS_RELEASE_TAG="v$version" \
		FSPRIMS_DECERNOR_BIN="$scratch/fake-decernor" \
		FSPRIMS_NPM_REGISTRY_URL="$npm_base" \
		FSPRIMS_SIGSTORE_TEST_ROOT="$test_root_file" \
		"$fixture/scripts/release-verify-registries.sh" "$scratch/full-stage" >"$scratch/out" 2>&1; then
		echo "error: release-verify-registries.sh accepted unanchored replacement $swapped" >&2
		exit 1
	fi
	grep -q "published release public material differs from verified commit" "$scratch/out" || {
		cat "$scratch/out" >&2
		exit 1
	}
	cp "$scratch/saved.$swapped" "$scratch/full-stage/$swapped"
	cp "$scratch/saved.SHA256SUMS" "$scratch/full-stage/SHA256SUMS"
	cp "$scratch/saved.SHA512SUMS" "$scratch/full-stage/SHA512SUMS"
done
echo '[ok] npm registry verification controls'
