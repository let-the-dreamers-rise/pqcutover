from pqcutover import kex, fix

GO = '''package srv
import "crypto/tls"
func cfg() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
}
'''


def test_go_detect_and_fix():
    f = kex.scan_text("srv/tls.go", GO)
    assert len(f) == 1 and f[0].rule == "go-curvepreferences"
    nt, n = fix.fix_kex_file("srv/tls.go", GO)
    assert n == 1 and "tls.X25519MLKEM768,\n\t\t\ttls.X25519," in nt
    assert kex.scan_text("srv/tls.go", nt) == []
    # idempotent
    assert fix.fix_kex_file("srv/tls.go", nt)[1] == 0


def test_go_inline():
    t = 'c := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}}'
    nt, n = fix.fix_kex_file("a.go", t)
    assert n == 1 and "[]tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}" in nt


def test_nginx():
    t = "server {\n  ssl_ecdh_curve X25519:prime256v1:secp384r1;\n}\n"
    assert kex.scan_text("nginx/site.conf", t)[0].groups == "X25519:prime256v1:secp384r1"
    nt, n = fix.fix_kex_file("nginx/site.conf", t)
    assert "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" in nt
    assert kex.scan_text("nginx/site.conf", nt) == []


def test_auto_and_pq_ignored():
    assert kex.scan_text("x.conf", "ssl_ecdh_curve auto;\n") == []
    assert kex.scan_text("x.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;\n") == []
    assert kex.scan_text("a.js", "tls.createServer({ecdhCurve: 'auto'})") == []


def test_node_java():
    nt, n = fix.fix_kex_file("a.js", "tls.createServer({ecdhCurve: 'P-256:X25519'})")
    assert "ecdhCurve: 'X25519MLKEM768:P-256:X25519'" in nt
    nt, n = fix.fix_kex_file("run.sh", 'java -Djdk.tls.namedGroups="secp256r1,x25519" -jar a.jar')
    assert 'namedGroups="X25519MLKEM768,secp256r1,x25519"' in nt


def test_go_nist_only_stays_nist(tmp_path):
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.26\n")
    t = 'c := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384, tls.CurveP256}}'
    nt, n = fix.fix_kex_file("a.go", t, root=str(tmp_path))
    assert "[]tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384" in nt
    (tmp_path / "go.mod").write_text("module x\n\ngo 1.24\n")
    nt, n = fix.fix_kex_file("a.go", t, root=str(tmp_path))
    assert "tls.X25519MLKEM768, tls.CurveP384" in nt
