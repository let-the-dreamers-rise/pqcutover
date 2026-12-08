from pqcutover import inventory


def test_go_python_js():
    u = inventory.scan_text("k.go", "k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\nr, _ := rsa.GenerateKey(rand.Reader, 2048)")
    assert {(x.primitive, x.detail) for x in u} == {("ECDSA", "P256"), ("RSA", "2048")}
    u = inventory.scan_text("k.py", "rsa.generate_private_key(public_exponent=65537, key_size=3072)")
    assert u[0].detail == "3072"
    u = inventory.scan_text("k.ts", "crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })")
    assert u[0].detail == "prime256v1"
    b = inventory.cbom(u)
    assert b["specVersion"] == "1.6" and b["components"][0]["type"] == "cryptographic-asset"
