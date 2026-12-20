from app.tls_server import TLS_MIN_VERSION, TLS12_CIPHERS
import ssl


def test_tls_minimum_is_12_or_newer():
    assert TLS_MIN_VERSION == ssl.TLSVersion.TLSv1_2


def test_tls12_cipher_policy_uses_ecdhe_and_aead_families():
    assert "ECDHE+AESGCM" in TLS12_CIPHERS
    assert "ECDHE+CHACHA20" in TLS12_CIPHERS
    assert "AES128-SHA" not in TLS12_CIPHERS
