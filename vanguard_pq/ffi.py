"""ctypes FFI bridge to zero-dependency Rust `libvanguard_pq.so` + Live OpenSSL 3.6.5 Bilateral Interop."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EK_BYTES = 1184
DK_BYTES = 2400
CT_BYTES = 1088
SS_BYTES = 32
SLH_PK_BYTES = 32
SLH_SK_BYTES = 64
SLH_SIG_BYTES = 17088

MLKEM_SPKI_HDR = bytes.fromhex("308204b2300b0609608648016503040402038204a100")
SLH_SPKI_HDR = bytes.fromhex("3030300b060960864801650304031b032100")


def locate_native_library() -> Path:
    repo_root = Path(__file__).resolve().parent.parent
    candidates = [
        repo_root / "native" / "vanguard-pq-core" / "target" / "release" / "libvanguard_pq.so",
        repo_root / "native" / "libvanguard_pq.so",
        Path("/usr/local/lib/libvanguard_pq.so"),
        Path.home() / ".local" / "lib" / "libvanguard_pq.so",
    ]
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(
        "libvanguard_pq.so not found. Build it via: "
        "cd native/vanguard-pq-core && cargo build --release"
    )


def _scrubbed_openssl_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        "LC_ALL": "C",
        "LANG": "C",
    }


def _as_bytes(buf: bytes | bytearray | memoryview, name: str, expected_len: int | None = None) -> bytes:
    if isinstance(buf, bytes):
        raw = buf
    elif isinstance(buf, (bytearray, memoryview)):
        raw = bytes(buf)
    else:
        raise TypeError(f"{name} must be bytes-like, got {type(buf).__name__}")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"Expected {expected_len}-byte {name}, got {len(raw)}")
    return raw


@dataclass
class PQIdentity:
    kem_ek: bytes
    kem_dk: bytes
    slh_pk: bytes
    slh_sk: bytes
    created_ms: int
    keygen_ms: float

    @property
    def fingerprint(self) -> str:
        return (self.slh_pk[:8] + self.kem_ek[:8]).hex()


class VanguardNativeEngine:
    """Thread-safe wrapper around the compiled zero-dependency Rust `libvanguard_pq.so`."""

    def __init__(self, lib_path: Path | None = None) -> None:
        self.lib_path = lib_path or locate_native_library()
        self._lib = ctypes.CDLL(str(self.lib_path))
        self._bind()

    def _bind(self) -> None:
        L = self._lib
        L.vpq_free_buf.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        L.vpq_free_buf.restype = None

        L.vpq_mlkem768_keygen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        L.vpq_mlkem768_keygen.restype = ctypes.c_int

        L.vpq_mlkem768_encaps.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        L.vpq_mlkem768_encaps.restype = ctypes.c_int

        L.vpq_mlkem768_decaps.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p]
        L.vpq_mlkem768_decaps.restype = ctypes.c_int

        L.vpq_slhdsa_keygen.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        L.vpq_slhdsa_keygen.restype = ctypes.c_int

        L.vpq_slhdsa_sign.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        L.vpq_slhdsa_sign.restype = ctypes.c_int

        L.vpq_slhdsa_verify.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
        L.vpq_slhdsa_verify.restype = ctypes.c_int

        L.vpq_vault_seal.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
        ]
        L.vpq_vault_seal.restype = ctypes.c_int

        L.vpq_vault_open.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
        ]
        L.vpq_vault_open.restype = ctypes.c_int

        L.vpq_correlate_json.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t),
        ]
        L.vpq_correlate_json.restype = ctypes.c_int

        L.vpq_bench_json.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        L.vpq_bench_json.restype = ctypes.c_int

        L.vpq_self_audit_json.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        L.vpq_self_audit_json.restype = ctypes.c_int

    def _take_buf(self, ptr: ctypes.c_void_p, length: ctypes.c_size_t) -> bytes:
        if not ptr.value:
            return b""
        try:
            return ctypes.string_at(ptr.value, length.value)
        finally:
            self._lib.vpq_free_buf(ptr, length.value)

    def mlkem768_keygen(self) -> tuple[bytes, bytes]:
        ek = ctypes.create_string_buffer(EK_BYTES)
        dk = ctypes.create_string_buffer(DK_BYTES)
        rc = self._lib.vpq_mlkem768_keygen(ek, dk)
        if rc != 0:
            raise RuntimeError("ML-KEM-768 keygen failed")
        return ek.raw, dk.raw

    def mlkem768_encaps(self, ek: bytes) -> tuple[bytes, bytes]:
        ek_b = _as_bytes(ek, "EK", EK_BYTES)
        ct = ctypes.create_string_buffer(CT_BYTES)
        ss = ctypes.create_string_buffer(SS_BYTES)
        rc = self._lib.vpq_mlkem768_encaps(ek_b, ct, ss)
        if rc != 0:
            raise ValueError("ML-KEM-768 encapsulation rejected invalid EK")
        return ct.raw, ss.raw

    def mlkem768_decaps(self, dk: bytes, ct: bytes) -> bytes:
        dk_b = _as_bytes(dk, "DK", DK_BYTES)
        ct_b = _as_bytes(ct, "CT", CT_BYTES)
        ss = ctypes.create_string_buffer(SS_BYTES)
        rc = self._lib.vpq_mlkem768_decaps(dk_b, ct_b, ss)
        if rc != 0:
            raise ValueError("ML-KEM-768 decapsulation rejected invalid DK")
        return ss.raw

    def slhdsa_keygen(self) -> tuple[bytes, bytes]:
        pk = ctypes.create_string_buffer(SLH_PK_BYTES)
        sk = ctypes.create_string_buffer(SLH_SK_BYTES)
        rc = self._lib.vpq_slhdsa_keygen(pk, sk)
        if rc != 0:
            raise RuntimeError("SLH-DSA-SHAKE-128f keygen failed")
        return pk.raw, sk.raw

    def slhdsa_sign(self, sk: bytes, msg: bytes) -> bytes:
        sk_b = _as_bytes(sk, "SLH-DSA SK", SLH_SK_BYTES)
        msg_b = _as_bytes(msg, "msg")
        sig = ctypes.create_string_buffer(SLH_SIG_BYTES)
        rc = self._lib.vpq_slhdsa_sign(sk_b, msg_b, len(msg_b), sig)
        if rc != 0:
            raise RuntimeError("SLH-DSA-SHAKE-128f signing failed")
        return sig.raw

    def slhdsa_verify(self, pk: bytes, msg: bytes, sig: bytes) -> bool:
        try:
            pk_b = _as_bytes(pk, "SLH-DSA PK", SLH_PK_BYTES)
            msg_b = _as_bytes(msg, "msg")
            sig_b = _as_bytes(sig, "SLH-DSA signature", SLH_SIG_BYTES)
        except (TypeError, ValueError):
            return False
        return self._lib.vpq_slhdsa_verify(pk_b, msg_b, len(msg_b), sig_b) == 1

    def generate_identity(self) -> PQIdentity:
        t0 = time.perf_counter()
        ek, dk = self.mlkem768_keygen()
        pk, sk = self.slhdsa_keygen()
        dt = (time.perf_counter() - t0) * 1000.0
        return PQIdentity(
            kem_ek=ek,
            kem_dk=dk,
            slh_pk=pk,
            slh_sk=sk,
            created_ms=int(time.time() * 1000),
            keygen_ms=dt,
        )

    def vault_seal(self, identity: PQIdentity, aad: bytes, plaintext: bytes) -> tuple[bytes, float]:
        ek_b = _as_bytes(identity.kem_ek, "identity.kem_ek", EK_BYTES)
        sk_b = _as_bytes(identity.slh_sk, "identity.slh_sk", SLH_SK_BYTES)
        aad_b = _as_bytes(aad, "aad")
        pt_b = _as_bytes(plaintext, "plaintext")
        t0 = time.perf_counter()
        ptr, length = ctypes.c_void_p(), ctypes.c_size_t()
        rc = self._lib.vpq_vault_seal(
            ek_b, sk_b,
            aad_b, len(aad_b),
            pt_b, len(pt_b),
            ctypes.byref(ptr), ctypes.byref(length),
        )
        dt = (time.perf_counter() - t0) * 1000.0
        if rc != 0:
            self._take_buf(ptr, length)
            raise RuntimeError("VPQ1 vault seal failed")
        return self._take_buf(ptr, length), dt

    def vault_open(self, identity: PQIdentity, aad: bytes, bundle: bytes) -> tuple[bool, bytes, str, float]:
        dk_b = _as_bytes(identity.kem_dk, "identity.kem_dk", DK_BYTES)
        pk_b = _as_bytes(identity.slh_pk, "identity.slh_pk", SLH_PK_BYTES)
        aad_b = _as_bytes(aad, "aad")
        bundle_b = _as_bytes(bundle, "bundle")
        t0 = time.perf_counter()
        ptr, length = ctypes.c_void_p(), ctypes.c_size_t()
        rc = self._lib.vpq_vault_open(
            dk_b, pk_b,
            aad_b, len(aad_b),
            bundle_b, len(bundle_b),
            ctypes.byref(ptr), ctypes.byref(length),
        )
        dt = (time.perf_counter() - t0) * 1000.0
        raw = self._take_buf(ptr, length)
        if rc == 0:
            return True, raw, "VERIFIED: FIPS 205 SLH-DSA-SHAKE-128f + FIPS 203 ML-KEM-768 + RFC 8439 AEAD", dt
        err_msg = raw.decode("utf-8", errors="replace") if raw else "VPQ1 vault open failed"
        return False, b"", err_msg, dt

    def correlate_tsv(self, tsv: str, enabled_mask: int = 0x3FFFF) -> dict[str, Any]:
        if not isinstance(tsv, str):
            raise TypeError(f"tsv must be str, got {type(tsv).__name__}")
        if isinstance(enabled_mask, bool) or not isinstance(enabled_mask, int):
            raise ValueError(f"enabled_mask must be int in [0, 0xFFFFFFFF], got {enabled_mask!r}")
        if enabled_mask < 0 or enabled_mask > 0xFFFFFFFF:
            raise ValueError(f"enabled_mask out of u32 range: {enabled_mask}")
        raw = tsv.encode("utf-8")
        ptr, length = ctypes.c_void_p(), ctypes.c_size_t()
        rc = self._lib.vpq_correlate_json(raw, len(raw), enabled_mask, ctypes.byref(ptr), ctypes.byref(length))
        buf = self._take_buf(ptr, length)
        if rc != 0 or not buf:
            raise RuntimeError("Native correlator FFI call failed")
        return json.loads(buf.decode("utf-8"))

    def benchmark(self) -> dict[str, Any]:
        ptr, length = ctypes.c_void_p(), ctypes.c_size_t()
        rc = self._lib.vpq_bench_json(ctypes.byref(ptr), ctypes.byref(length))
        buf = self._take_buf(ptr, length)
        if rc != 0 or not buf:
            raise RuntimeError("Native benchmark FFI call failed")
        return json.loads(buf.decode("utf-8"))

    def self_audit(self) -> dict[str, Any]:
        ptr, length = ctypes.c_void_p(), ctypes.c_size_t()
        rc = self._lib.vpq_self_audit_json(ctypes.byref(ptr), ctypes.byref(length))
        buf = self._take_buf(ptr, length)
        if rc != 0 or not buf:
            raise RuntimeError("Native self-audit FFI call failed")
        return json.loads(buf.decode("utf-8"))

    def run_openssl_bilateral_interop(self) -> dict[str, Any]:
        """Run live 4-way cross-runtime verification between Rust `libvanguard_pq.so` and system OpenSSL."""
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            return {"available": False, "openssl_version": "not installed", "passed": 0, "total": 4, "checks": []}

        env = _scrubbed_openssl_env()
        try:
            ver_proc = subprocess.run([openssl_bin, "version"], capture_output=True, text=True, check=False, timeout=15, env=env)
            openssl_ver = ver_proc.stdout.strip() or "unknown"
            kem_list = subprocess.run([openssl_bin, "list", "-kem-algorithms"], capture_output=True, text=True, check=False, timeout=15, env=env).stdout
            sig_list = subprocess.run([openssl_bin, "list", "-signature-algorithms"], capture_output=True, text=True, check=False, timeout=15, env=env).stdout
        except (subprocess.TimeoutExpired, OSError) as exc:
            return {"available": False, "openssl_version": f"error: {exc}", "passed": 0, "total": 4, "checks": []}

        has_kem = "ML-KEM-768" in kem_list
        has_slh = "SLH-DSA-SHAKE-128f" in sig_list

        checks: list[dict[str, Any]] = []
        if not (has_kem and has_slh):
            return {
                "available": False,
                "openssl_version": openssl_ver,
                "reason": "System OpenSSL lacks ML-KEM-768 / SLH-DSA-SHAKE-128f (requires OpenSSL 3.5+)",
                "passed": 0,
                "total": 4,
                "checks": checks,
            }

        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)

            # 1. ML-KEM-768: Rust KeyGen -> OpenSSL Encaps -> Rust Decaps (+ FO implicit reject)
            t0 = time.perf_counter()
            try:
                ek, dk = self.mlkem768_keygen()
                (td / "r_kem.der").write_bytes(MLKEM_SPKI_HDR + ek)
                subprocess.run([
                    openssl_bin, "pkeyutl", "-encap", "-pubin",
                    "-inkey", str(td / "r_kem.der"), "-keyform", "DER",
                    "-out", str(td / "o_ct.bin"), "-secret", str(td / "o_ss.bin"),
                ], check=True, capture_output=True, timeout=30, env=env)
                o_ct = (td / "o_ct.bin").read_bytes()
                o_ss = (td / "o_ss.bin").read_bytes()
                if len(o_ct) != CT_BYTES or len(o_ss) != SS_BYTES:
                    raise ValueError(f"Unexpected OpenSSL encaps sizes: CT={len(o_ct)}, SS={len(o_ss)}")
                r_ss = self.mlkem768_decaps(dk, o_ct)
                tampered_ct = bytearray(o_ct)
                tampered_ct[0] ^= 0x01
                r_ss_bad = self.mlkem768_decaps(dk, bytes(tampered_ct))
                ok1 = (r_ss == o_ss) and (r_ss_bad != o_ss)
                detail1 = f"Bit-exact 32B SS={r_ss.hex()[:24]}... (CT={len(o_ct):,} B, FO-reject=ok)"
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError, OSError) as exc:
                ok1 = False
                detail1 = f"Interop failed: {exc}"
            checks.append({
                "id": "OSSL-01",
                "name": "FIPS 203 ML-KEM-768: Rust KeyGen -> OpenSSL Encaps -> Rust Decaps",
                "passed": ok1,
                "ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "detail": detail1,
            })

            # 2. ML-KEM-768: OpenSSL KeyGen -> Rust Encaps -> OpenSSL Decaps
            t0 = time.perf_counter()
            try:
                subprocess.run([openssl_bin, "genpkey", "-algorithm", "ML-KEM-768", "-out", str(td / "o_priv.der"), "-outform", "DER"], check=True, capture_output=True, timeout=30, env=env)
                subprocess.run([openssl_bin, "pkey", "-in", str(td / "o_priv.der"), "-inform", "DER", "-pubout", "-out", str(td / "o_pub.der"), "-outform", "DER"], check=True, capture_output=True, timeout=30, env=env)
                o_ek_der = (td / "o_pub.der").read_bytes()
                if len(o_ek_der) != len(MLKEM_SPKI_HDR) + EK_BYTES or not o_ek_der.startswith(MLKEM_SPKI_HDR):
                    raise ValueError(f"Unexpected OpenSSL ML-KEM-768 SPKI DER header (len={len(o_ek_der)})")
                r_ct, r_ss2 = self.mlkem768_encaps(o_ek_der[len(MLKEM_SPKI_HDR):])
                (td / "r_ct.bin").write_bytes(r_ct)
                subprocess.run([
                    openssl_bin, "pkeyutl", "-decap",
                    "-inkey", str(td / "o_priv.der"), "-keyform", "DER",
                    "-in", str(td / "r_ct.bin"), "-secret", str(td / "o_ss2.bin"),
                ], check=True, capture_output=True, timeout=30, env=env)
                o_ss2 = (td / "o_ss2.bin").read_bytes()
                if len(o_ss2) != SS_BYTES:
                    raise ValueError(f"Unexpected OpenSSL decap SS len={len(o_ss2)}")
                ok2 = (r_ss2 == o_ss2)
                detail2 = f"Bit-exact 32B SS={r_ss2.hex()[:24]}... (EK=1,184 B)"
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError, OSError) as exc:
                ok2 = False
                detail2 = f"Interop failed: {exc}"
            checks.append({
                "id": "OSSL-02",
                "name": "FIPS 203 ML-KEM-768: OpenSSL KeyGen -> Rust Encaps -> OpenSSL Decaps",
                "passed": ok2,
                "ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "detail": detail2,
            })

            # 3. SLH-DSA-SHAKE-128f: Rust Sign -> OpenSSL Verify
            msg = b"Vanguard-PQ Live Bilateral FIPS 205 Evidence Integrity Check"
            (td / "msg.bin").write_bytes(msg)
            t0 = time.perf_counter()
            try:
                spk, ssk = self.slhdsa_keygen()
                r_sig = self.slhdsa_sign(ssk, msg)
                (td / "r_slh.der").write_bytes(SLH_SPKI_HDR + spk)
                (td / "r_slh.sig").write_bytes(r_sig)
                vproc = subprocess.run([
                    openssl_bin, "pkeyutl", "-verify", "-pubin",
                    "-inkey", str(td / "r_slh.der"), "-keyform", "DER",
                    "-rawin", "-in", str(td / "msg.bin"), "-sigfile", str(td / "r_slh.sig"),
                ], capture_output=True, text=True, check=False, timeout=30, env=env)
                ok3 = vproc.returncode == 0
                detail3 = (vproc.stdout.strip() or vproc.stderr.strip() or "Verified")
            except (subprocess.TimeoutExpired, ValueError, RuntimeError, OSError) as exc:
                ok3 = False
                detail3 = f"Interop failed: {exc}"
            checks.append({
                "id": "OSSL-03",
                "name": "FIPS 205 SLH-DSA-SHAKE-128f: Rust Sign (17,088 B) -> OpenSSL Verify",
                "passed": ok3,
                "ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "detail": detail3,
            })

            # 4. SLH-DSA-SHAKE-128f: OpenSSL Sign -> Rust Verify (+ negative tamper check)
            t0 = time.perf_counter()
            try:
                subprocess.run([openssl_bin, "genpkey", "-algorithm", "SLH-DSA-SHAKE-128f", "-out", str(td / "o_slh_priv.der"), "-outform", "DER"], check=True, capture_output=True, timeout=30, env=env)
                subprocess.run([openssl_bin, "pkey", "-in", str(td / "o_slh_priv.der"), "-inform", "DER", "-pubout", "-out", str(td / "o_slh_pub.der"), "-outform", "DER"], check=True, capture_output=True, timeout=30, env=env)
                subprocess.run([
                    openssl_bin, "pkeyutl", "-sign",
                    "-inkey", str(td / "o_slh_priv.der"), "-keyform", "DER",
                    "-rawin", "-in", str(td / "msg.bin"), "-out", str(td / "o_slh.sig"),
                ], check=True, capture_output=True, timeout=30, env=env)
                o_slh_der = (td / "o_slh_pub.der").read_bytes()
                if len(o_slh_der) != len(SLH_SPKI_HDR) + SLH_PK_BYTES or not o_slh_der.startswith(SLH_SPKI_HDR):
                    raise ValueError(f"Unexpected OpenSSL SLH-DSA SPKI DER header (len={len(o_slh_der)})")
                o_pk = o_slh_der[len(SLH_SPKI_HDR):]
                o_sig = (td / "o_slh.sig").read_bytes()
                if len(o_sig) != SLH_SIG_BYTES:
                    raise ValueError(f"Unexpected OpenSSL SLH-DSA signature size: {len(o_sig)}")
                ok4 = self.slhdsa_verify(o_pk, msg, o_sig) and (not self.slhdsa_verify(o_pk, msg + b"!", o_sig))
                detail4 = "Rust FIPS 205 verifier accepted valid OpenSSL sig & rejected mutated msg (PK=32 B, SIG=17,088 B)" if ok4 else "Rust FIPS 205 verifier failed OpenSSL signature check"
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError, OSError) as exc:
                ok4 = False
                detail4 = f"Interop failed: {exc}"
            checks.append({
                "id": "OSSL-04",
                "name": "FIPS 205 SLH-DSA-SHAKE-128f: OpenSSL Sign (17,088 B) -> Rust Verify",
                "passed": ok4,
                "ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "detail": detail4,
            })

        return {
            "available": True,
            "openssl_version": openssl_ver,
            "passed": sum(1 for c in checks if c["passed"]),
            "total": len(checks),
            "checks": checks,
        }
