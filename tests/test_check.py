"""Run with: python -m pytest. All DNS answers here are made up, nothing goes over the network."""
import base64
import json
from pathlib import Path

import dns.exception
import dns.resolver
import pytest

import email_dns_check as e

KEY = {     # public halves of throw-away keys
    1024: "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDC1d5rgpevu1VD663Dn/f91T1CcO1CLJ8rDrak1rN6u1wsCIMk7xRI6XVTF+ubrPQYucydtCpsfupyZW4ooxbtWxU/zuFnBKy7h1JwIRvV7EHhflnjtf/Bh8H9M4IkkNWCvc53jURIxFG6ZCzoYGXzwiCp6zVjGgZ91FQeQTqRdwIDAQAB",
    2048: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7RWTrf1xTlEcqdJFR0FWHEFeTP6UZ8bto4HaoxnUtzu0hkvjavx8U+SAl7Ent9naYeStHe85ORu3u9ERSV5LEVRSSKQ+uHfPxfsTpbHnidYEzXorfGn7FuB1IYBGRyR7VjLx91m7MXtr34AE2we5jMaSlMDb5PBxVc3y8LdG1Gp3pU9sN09WDIEgRvGHzVY635wQgjpYsQeZl7v6aTwMBHMCR5CTCDadQ1VYm/2pcZBXNkA4BouqhwQRB1nTQQan78qQI9ahrv/ihH345LIMcJzxqpat/WV4dZ+96QjnE3g5Zy6SQ+egt6ynkJv9EzCq0PxPiSt+a+1TRQji6QD72wIDAQAB",
    512: "MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAL6CCNC3BWi7jKbRlrGegWTMkKXgqLEfRxX4AdCha8EnjlseqIwaPhZwE0Z/lZYEAvvcdatpqq6jaWL8FtZvdX8CAwEAAQ==",
}
ED = base64.b64encode(bytes(range(32))).decode()


class FakeDns(e.Dns):
    def __init__(self, zone, broken=()):
        self.zone, self.broken, self.cache, self.asked = zone, broken, {}, []

    def ask(self, name, kind):
        self.asked.append((name, kind))
        if name in self.broken:
            raise e.DnsTrouble(f"{name} {kind}: timed out")
        return self.zone.get((name, kind), [])


def run(spf="v=spf1 ip4:192.0.2.1 -all", dmarc="v=DMARC1; p=reject; rua=mailto:d@shop.example", zone=None, domain="shop.example", broken=(), **options):
    z = {("shop.example", "NS"): ["ns1.shop.example."], ("shop.example", "MX"): ["10 mx.shop.example"], ("shop.example", "A"): ["192.0.2.1"], **(zone or {})}
    if spf is not None:
        z["shop.example", "TXT"] = ["unrelated=1", *([spf] if isinstance(spf, str) else spf)]
    if dmarc is not None:
        z["_dmarc.shop.example", "TXT"] = [dmarc] if isinstance(dmarc, str) else dmarc
    dns_ = FakeDns(z, broken)
    r = e.check(domain, dns_, **options)
    r.dns = dns_
    return r


def said(r, part, *levels):
    return [f.text + " | " + f.fix for f in r.findings if f.part == part and f.level in (levels or ("error", "warning"))]


def service(n, name="big.example"):
    """A provider whose include costs n lookups in total."""
    return {(name, "TXT"): ["v=spf1 " + " ".join(f"include:n{i}.{name}" for i in range(n - 1)) + " -all"],
            **{(f"n{i}.{name}", "TXT"): ["v=spf1 ip4:198.51.100.1 -all"] for i in range(n - 1)}}


# ---------------------------------------------------------------- SPF

@pytest.mark.parametrize("spf", [
    "v=spf1 ip4:192.0.2.1 -all", "V=SPF1 a mx ~ALL", "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 ip6:2001:db8::1 -all", "v=spf1 a/24 mx/24//64 a:shop.example/28 -all",
    "v=spf1 +ip4:192.0.2.1 ?ip4:192.0.2.2 ~all", "v=spf1 exists:%{i}._spf.shop.example -all", "v=spf1 ip4:192.0.2.1 exp=why.shop.example -all", "v=spf1  ip4:192.0.2.1   ~all",
])
def test_good_spf(spf):
    r = run(spf)
    assert said(r, "SPF") == [] and r.spf_lookups_exact


@pytest.mark.parametrize("spf, expect", [
    ("v=spf1 ip:192.0.2.1 -all", "Write ip4:192.0.2.1"), ("v=spf1 ip4:192.0.2 -all", "one address"), ("v=spf1 ip4:192.0.2.1/33 -all", "not valid"), ("v=spf1 ip4:2001:db8::1 -all", "not valid"),
    ("v=spf1 include: _spf.big.example -all", "Remove the space"), ("v=spf1 include -all", "Remove the space"), ("v=spf1 include:a.exampleinclude:b.example -all", "A space is missing"),
    ("v=spf1 _spf.big.example -all", "write include:_spf.big.example"), ("v=spf1 a v=spf1 mx -all", "stands in the record twice"), ("v=spf1 a –all", "special character"), ("v=spf1 a -all.", "not valid"), ("v=spf1 a, mx -all", "not valid"),
    ("v=spf1 a +all", "every server in the world"), ("v=spf1 a all", "every server in the world"), ("v=spf1 a ?all", "ends with ?all"), ("v=spf1 a", "does not end with"),
    ("v=spf1 -all a", "a is ignored"), ("v=spf1 redirect=big.example -all", "redirect=big.example is ignored"), ("v=spf1 ptr -all", "ptr is slow"),
    ("v=spf1 include:nothing.example -all", "no SPF record"), ("v=spf1 a:gone.example -all", "nothing in DNS: a:gone.example"),
    ("v=spf1 a:x.example a:y.example mx:z.example -all", "may stop after 2"), ("v=spf1 include:shop.example -all", "in a circle: shop.example -> shop.example"),
    ("v=spf-1 a -all", "no SPF record"), ('"v=spf1 a -all"', "looks like SPF"), ("v=spf1;a -all", "looks like SPF"), (["v=spf1 a -all", "v=spf1 mx -all"], "There are 2 SPF records"), (None, "There is no SPF record"),
])
def test_bad_spf(spf, expect):
    assert any(expect in x for x in said(run(spf), "SPF")), said(run(spf), "SPF")


def test_lookups_are_counted_with_the_nested_ones():
    r = run("v=spf1 a mx include:big.example include:big.example exists:shop.example ip4:192.0.2.1 -all", zone=service(3))
    assert r.spf_lookups == 1 + 1 + 3 + 3 + 1               # the same include twice costs twice
    assert [(t.text, t.lookups) for t in r.spf_terms][2] == ("include:big.example", 3)
    assert len([x for x in r.dns.asked if x == ("big.example", "TXT")]) == 1


@pytest.mark.parametrize("n, level", [(8, "ok"), (9, "warning"), (10, "warning"), (11, "error")])
def test_limit_of_ten(n, level):
    r = run("v=spf1 include:big.example -all", zone=service(n))
    assert r.spf_lookups == n and said(r, "SPF", level)
    if n == 11:
        assert "include:big.example (11)" in said(r, "SPF", "error")[0]


def test_redirect_and_parts_after_all():
    r = run("v=spf1 redirect=big.example", zone=service(2))
    assert r.spf_lookups == 2 and said(r, "SPF") == []
    assert run("v=spf1 -all include:big.example", zone=service(2)).spf_lookups == 0


def test_include_with_a_macro_gives_at_least():
    r = run("v=spf1 include:%{i}._spf.big.example -all")
    assert r.spf_lookups == 1 and not r.spf_lookups_exact and "at least 1" in said(r, "SPF", "note")[0]


def test_endless_tree_is_cut():
    zone = {(f"x{i}.example", "TXT"): [f"v=spf1 include:x{i + 1}.example include:x{i + 1}.example -all"] for i in range(40)}
    r = run("v=spf1 include:x0.example -all", zone=zone)
    assert r.spf_lookups > 10 and len(r.dns.asked) < 300 and any("at least" in x for x in said(r, "SPF", "error"))


def test_error_inside_a_provider_names_the_provider():
    r = run("v=spf1 include:big.example -all", zone={("big.example", "TXT"): ["v=spf1 ip4:999.1.1.1 -all"]})
    assert "in the record of big.example" in said(r, "SPF", "error")[0]


# ---------------------------------------------------------------- DKIM

def dkim(record, selector="s9", **options):
    return run(zone={(f"{selector}._domainkey.shop.example", "TXT"): [record] if isinstance(record, str) else record}, selectors=["s9"], **options)


@pytest.mark.parametrize("record, level, expect", [
    (f"v=DKIM1; k=rsa; p={KEY[2048]}", "ok", "2048 bits"), (f"p={KEY[2048]}", "ok", "2048 bits"), (f"v=DKIM1; k=ed25519; p={ED}", "ok", "ed25519"),
    (f"v=DKIM1; p={KEY[2048][:100]} {KEY[2048][100:]}", "ok", "2048 bits"), (f"v=DKIM1; p={KEY[1024]}", "warning", "1024 bits"), (f"v=DKIM1; p={KEY[512]}", "error", "only 512 bits"),
    (f"v=DKIM1; p={KEY[2048][:252]}", "error", "damaged or cut"), ("v=DKIM1; p=", "note", "withdrawn"), ("v=DKIM1; p=@@", "error", "damaged"), ("v=DKIM1 p=abc", "error", "damaged"),
    (f"v=DKIM1; t=y:s; p={KEY[2048]}", "warning", "test mode"), ("v=DKIM1; k=ed25519; p=AAAA", "error", "damaged"), ("hello", "error", "damaged"),
])
def test_keys(record, level, expect):
    assert expect in " ".join(said(dkim(record), "DKIM", level))


def test_missing_selector_is_an_error_but_a_failed_guess_is_not():
    assert "no DKIM record at s9._domainkey" in said(run(selectors=["s9"]), "DKIM", "error")[0]
    r = run()
    assert said(r, "DKIM") == [] and "does not mean that there is none" in said(r, "DKIM", "note")[0]


def test_guess_finds_a_usual_name():
    r = run(zone={("google._domainkey.shop.example", "TXT"): [f"v=DKIM1; k=rsa; p={KEY[2048]}"], ("s1._domainkey.shop.example", "TXT"): ["parked"]})
    assert list(r.dkim) == ["google"]
    assert not run(zone={("google._domainkey.shop.example", "TXT"): ["v=DKIM1; p="]}, guess=False).dkim


def test_wildcard_is_not_a_key():
    class Wild(FakeDns):
        def ask(self, name, kind):
            return ["v=DKIM1; p="] if "._domainkey." in name else super().ask(name, kind)
    r = e.check("shop.example", Wild({("shop.example", "NS"): ["x"]}), ["s9"])
    assert not r.dkim and said(r, "DKIM", "error")


# ---------------------------------------------------------------- DMARC

@pytest.mark.parametrize("dmarc, expect", [
    ("v=DMARC1; p=none; rua=mailto:d@shop.example", "still delivered"), ("v=DMARC1 p=none", "not valid DMARC"), ("v=DMARC1; p=none rua=mailto:d@shop.example", "p=none rua"),
    ("v=DMARC1; p=block", "p=block is not valid"), ("v=DMARC1; rua=mailto:d@shop.example", "no p="), ("v=dmarc1; p=none", "not valid DMARC"), ("p=reject; v=DMARC1", "not valid DMARC"),
    ("v=DMARC1; p=reject", "no address for reports"), ("v=DMARC1; p=reject; rua=d@shop.example", "Write it with mailto:"), ("v=DMARC1; p=reject; sp=none; rua=mailto:d@shop.example", "protected less"),
    ("v=DMARC1; p=reject; pct=20; rua=mailto:d@shop.example", "only to a part"), ("v=DMARC1; p=reject; t=y; rua=mailto:d@shop.example", "test mode"), ("v=DMARC1; p=reject; adkim=x; rua=mailto:d@shop.example", "adkim=x"), ("v=DMARC1; p=reject; sp=no; rua=mailto:d@shop.example", "sp=no"),
    ("v=DMARC1; p=reject; rua=mailto:d@reports.example", "reports.example does not confirm"), (["v=DMARC1; p=none", "v=DMARC1; p=reject"], "There are 2 DMARC records"),
    ("v=DMARC1; p=none; hello; rua=mailto:d@shop.example", "without ="), (None, "There is no DMARC record"),
])
def test_bad_dmarc(dmarc, expect):
    assert any(expect in x for x in said(run(dmarc=dmarc), "DMARC")), said(run(dmarc=dmarc), "DMARC")


@pytest.mark.parametrize("dmarc", ["v=DMARC1;p=reject;rua=mailto:d@shop.example", "v=DMARC1; p=quarantine; rua=mailto:d@mail.shop.example!10m, mailto:x@shop.example; ruf=mailto:x@shop.example; fo=1;", "v=DMARC1; p=REJECT; pct=100; rua=mailto:d@shop.example"])
def test_good_dmarc(dmarc):
    assert said(run(dmarc=dmarc), "DMARC") == []


def test_outside_address_with_permission():
    r = run(dmarc="v=DMARC1; p=reject; rua=mailto:d@reports.example", zone={("shop.example._report._dmarc.reports.example", "TXT"): ["v=DMARC1;"]})
    assert said(r, "DMARC") == []


def test_subdomain_uses_the_record_of_the_parent():
    zone = {("news.shop.example", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"]}
    r = run(domain="news.shop.example", zone=zone, dmarc="v=DMARC1; p=reject; sp=none; rua=mailto:d@shop.example")
    assert r.dmarc_at == "_dmarc.shop.example" and any("policy is none" in x for x in said(r, "DMARC", "warning"))
    assert said(run(domain="news.shop.example", zone=zone), "DMARC") == []


# ---------------------------------------------------------------- the rest

def test_domain_that_sends_no_mail():
    r = run("v=spf1 -all", "v=DMARC1; p=reject", {("shop.example", "MX"): ["0 "]})
    assert not r.has("error", "warning") and "does not receive" in said(r, "MX", "ok")[0]


def test_no_answer_is_never_called_missing():
    r = run(broken=("_dmarc.shop.example",))
    assert "Not fully checked" in said(r, "DMARC")[0] and not r.has("error")
    r = run("v=spf1 include:big.example -all", broken=("big.example",))
    assert "Not fully checked" in said(r, "SPF")[0] and not r.has("error")


@pytest.mark.parametrize("given, name", [("Shop.Example.", "shop.example"), ("info@shop.example", "shop.example"), ("https://shop.example/about", "shop.example"), ("bücher.example", "xn--bcher-kva.example")])
def test_domain_as_people_write_it(given, name):
    assert e.clean_domain(given) == name


@pytest.mark.parametrize("given", ["", "shop", "a b.example", "-x.example", "x..example"])
def test_not_a_domain(given):
    with pytest.raises(ValueError):
        e.clean_domain(given)


def test_command_line(monkeypatch, capsys):
    zone = {("shop.example", "NS"): ["x"], ("shop.example", "TXT"): ["v=spf1 a:shop.example +all"], ("shop.example", "A"): ["192.0.2.1"]}
    monkeypatch.setattr(e, "Dns", lambda servers, timeout: FakeDns(zone))
    assert e.main(["shop.example"]) == 1
    out = capsys.readouterr().out
    assert "every server in the world" in out and "1  a:shop.example" in out and "ERROR" in out
    assert e.main(["shop.example", "--json", "--fail-on", "never"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["spf_lookups"] == 1
    assert e.main(["gone.example"]) == 2 and "does not exist" in capsys.readouterr().err


def test_dns_library_errors(monkeypatch):
    d = e.Dns(["192.0.2.53"])
    def fail(error):
        def resolve(*_):
            raise error
        return resolve
    monkeypatch.setattr(d.resolver, "resolve", fail(dns.resolver.NXDOMAIN()))
    assert d.get("a.example", "TXT") == []
    monkeypatch.setattr(d.resolver, "resolve", fail(dns.exception.Timeout()))
    with pytest.raises(e.DnsTrouble):
        d.get("b.example", "TXT")


def test_example_in_the_readme():
    """The broken domain shown in the README is this one."""
    zone = {("mail-service.example", "TXT"): ["v=spf1 ip4:198.51.100.0/24 include:eu.mail-service.example include:us.mail-service.example -all"],
            ("eu.mail-service.example", "TXT"): ["v=spf1 ip4:198.51.100.0/24 -all"], ("us.mail-service.example", "TXT"): ["v=spf1 ip4:198.51.100.0/24 -all"],
            ("s1._domainkey.shop.example", "TXT"): [f"v=DKIM1; k=rsa; p={KEY[1024]}"]}
    r = run(["v=spf1 mx include:mail-service.example ~all", "v=spf1 ip:192.0.2.10 -all"], "v=DMARC1 p=none", zone)
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    assert e.text(r) in readme
