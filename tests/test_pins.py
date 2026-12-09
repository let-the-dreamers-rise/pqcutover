import json, re
from pqcutover import pins, fix, cadb

WE1 = "kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4="       # GTS WE1, EC P-256 intermediate
ARCA3 = "NqvDJlas/GRcYbcWE8S/IceH9cq77kg0jVhZeAPXq8k="     # Amazon Root CA 3, EC P-256 root
R4 = "mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c="        # GTS Root R4, EC P-384 root
LEAF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="      # not a CA key


def test_cadb_knows_keys():
    assert cadb.describe(cadb.lookup_b64(WE1))["key"] == "EC-P256"
    assert cadb.describe(cadb.lookup_b64(R4))["key"] == "EC-P384"
    hx = cadb.lookup_b64(ARCA3)["spki_sha256_hex"]
    assert cadb.lookup_hex(hx.upper())[0] == ARCA3


def one(text, path="a.kt"):
    s = pins.scan_text(path, text)
    assert len(s) == 1, s
    return s[0]


def test_okhttp_p256_only_breaks():
    t = f'CertificatePinner.Builder()\n  .add("api.x.com", "sha256/{WE1}")\n  .add("api.x.com", "sha256/{ARCA3}")\n  .build()'
    s = one(t)
    assert s.verdict == "breaks" and s.hosts == ["api.x.com"]


def test_partial_and_review():
    # GTS pauses ECDSA issuance: WE1 + R4 without GTS Root R1 still breaks
    assert one(f'pins = ["{WE1}", "{R4}"]', "a.ts").verdict == "breaks"
    assert one(f'pins = ["{ARCA3}", "9+ze1cZgR9KO1kZrVDxA4HQ6voHRCSVNz4RdTCx4U8U="]', "a.ts").verdict == "partial"
    assert one(f'// pin-set\npins = ["sha256/{WE1}",\n "sha256/{LEAF}"]', "a.ts").verdict == "review"


def test_android_xml_and_fix():
    t = f'''<network-security-config>
  <domain-config>
    <domain includeSubdomains="true">api.x.com</domain>
    <pin-set expiration="2027-06-01">
      <pin digest="SHA-256">{ARCA3}</pin>
    </pin-set>
  </domain-config>
</network-security-config>'''
    s = one(t, "res/xml/network_security_config.xml")
    assert s.verdict == "breaks"
    nt, added = fix.fix_pinset(t, s)
    assert added and all(a["key"] != "EC-P256" for a in added)
    assert any(a["cn"] == "Amazon Root CA 4" for a in added)
    import xml.dom.minidom
    xml.dom.minidom.parseString(nt)  # still valid XML
    assert one(nt, "res/xml/network_security_config.xml").verdict == "partial"


def test_json_fix_keeps_valid_json():
    t = '{\n  "pins": [\n    "sha256/%s"\n  ]\n}' % WE1
    s = one(t, "pins.json")
    nt, added = fix.fix_pinset(t, s)
    assert added
    assert json.loads(nt)["pins"][-1] == "sha256/" + WE1
    assert one(nt, "pins.json").verdict == "partial"


def test_hex_pins():
    hx = cadb.lookup_b64(WE1)["spki_sha256_hex"]
    assert one(f'const PIN = "{hx}" // spki pin', "a.go").verdict == "breaks"


def test_catalog_skipped():
    allk = list(cadb.all_keys())[:30]
    t = "\n".join(allk)
    s = pins.scan_text("etc/ca_hashes.txt", t)
    assert s and all(x.verdict == "catalog" for x in s)


def test_random_base64_not_flagged():
    assert pins.scan_text("a.js", 'const x = "' + LEAF + '"') == []


def test_embedded_pem():
    import base64
    der = open("/tmp/certs/we1.crt", "rb").read() if __import__("os").path.exists("/tmp/certs/we1.crt") else None
    if der is None:
        return
    pem = "-----BEGIN CERTIFICATE-----\n" + "\n".join(re.findall(".{1,64}", base64.b64encode(der).decode())) + "\n-----END CERTIFICATE-----"
    s = one(pem, "certs/pinned.pem")
    assert s.verdict == "breaks" and s.pins[0].form == "pem"


def test_fix_rewrites_comment_names():
    t = 'val pins = arrayOf(\n    "sha256/%s", // WE1\n    "sha256/%s" // GTS Root R4\n)' % (WE1, R4)
    s = one(t, "A.kt")
    nt, added = fix.fix_pinset(t, s)
    assert '"sha256/hxqRlPTu1bMS/0DITB1SSu0vd4u/8l8TjPgfaAp63Gc=", // GTS Root R1' in nt
    assert one(nt, "A.kt").verdict == "partial"
