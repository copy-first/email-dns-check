"""Checks the SPF, DKIM and DMARC records of a domain and explains the result in plain words.

    email-dns-check example.com
    email-dns-check example.com --selector google --selector s1 --json

Only public DNS is read. No mail is sent and no mail server is contacted.
"""
import argparse
import base64
import binascii
import ipaddress
import json
import re
import secrets
import sys
from dataclasses import asdict, dataclass, field

import dns.exception
import dns.resolver

__version__ = "1.0.0"

MAX_LOOKUPS = 10        # RFC 7208, 4.6.4: more than that and the receiver stops with an error
MAX_EMPTY = 2           # the same for lookups that return nothing
STOP_AT = 60            # we stop following a broken record here

# Selectors that mail services commonly use. DNS has no way to list selectors, so this is only a guess.
SELECTORS = """
    default dkim mail email key1 k1 k2 k3 s1 s2 s1024 s2048 selector1 selector2 google 20230601 zoho zmail fm1 fm2 fm3
    protonmail protonmail2 protonmail3 mxvault mandrill mailjet smtp smtpapi pm sendgrid sib brevo1 brevo2 mailerlite ml
    hs1 hs2 klaviyo kl kl2 amazonses cm mta everlytickey1 dkim1 dkim2 sig1 turbo-smtp resend
""".split()


class DnsTrouble(Exception):
    """The DNS server did not give an answer. This is never reported as a missing record."""


class Dns:
    """Reads records. An empty list means that the name has no such record."""

    def __init__(self, servers: list[str] | None = None, timeout: float = 5.0) -> None:
        self.resolver = dns.resolver.Resolver(configure=not servers)
        if servers:
            self.resolver.nameservers = servers
        self.resolver.lifetime = timeout
        self.cache: dict[tuple[str, str], list[str]] = {}

    def get(self, name: str, kind: str) -> list[str]:
        name = name.rstrip(".").lower()
        if (name, kind) not in self.cache:
            self.cache[name, kind] = self.ask(name, kind)
        return self.cache[name, kind]

    def ask(self, name: str, kind: str) -> list[str]:
        try:
            answer = self.resolver.resolve(name + ".", kind)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as e:
            raise DnsTrouble(f"{name} {kind}: {str(e).splitlines()[0] if str(e) else type(e).__name__}") from e
        if kind == "TXT":       # one record can be split into several strings; they are joined without a space
            return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
        if kind == "MX":
            return [f"{r.preference} {r.exchange.to_text().rstrip('.').lower()}" for r in answer]
        return [r.to_text() for r in answer]


@dataclass
class Finding:
    level: str          # error, warning, note, ok
    part: str           # MX, SPF, DKIM, DMARC
    text: str
    fix: str = ""


@dataclass
class Term:
    """One part of an SPF record, with the DNS lookups it costs, nested ones included."""
    text: str
    lookups: int = 0
    inside: list["Term"] = field(default_factory=list)


@dataclass
class Report:
    domain: str
    mx: list[str] = field(default_factory=list)
    spf: str | None = None
    spf_lookups: int = 0
    spf_lookups_exact: bool = True
    spf_terms: list[Term] = field(default_factory=list)
    dkim: dict[str, str] = field(default_factory=dict)
    dmarc: str | None = None
    dmarc_at: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def add(self, level: str, part: str, text: str, fix: str = "") -> None:
        if not any((f.level, f.part, f.text) == (level, part, text) for f in self.findings):
            self.findings.append(Finding(level, part, text, fix))

    def has(self, *levels: str) -> bool:
        return any(f.level in levels for f in self.findings)


def plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


# ---------------------------------------------------------------- MX

def check_mx(dns_: Dns, r: Report) -> None:
    r.mx = sorted(dns_.get(r.domain, "MX"), key=lambda x: int(x.split()[0]))
    if [x.split(" ", 1)[1:] for x in r.mx] in ([[""]], [["."]]):
        r.add("ok", "MX", "The domain says that it does not receive mail (null MX).")
    elif r.mx:
        r.add("ok", "MX", f"Mail for the domain goes to {', '.join(x.split()[1] for x in r.mx[:3])}{' and others' if len(r.mx) > 3 else ''}.")
    else:
        r.add("note", "MX", "There is no MX record, so the domain probably does not receive mail. Replies and bounces will be lost.",
              "If the domain sends mail, add the MX record from your mail provider.")


# ---------------------------------------------------------------- SPF

IS_SPF = re.compile(r"v=spf1( |$)", re.I)
HOST = r"[A-Za-z0-9_%{}.+=/,-]+?"
MECHANISM = re.compile(rf"([+?~-]?)(all|include|a|mx|ptr|exists|ip4|ip6)(?::({HOST}|[0-9A-Fa-f:.]+(?:/\d+)?))?((?:/\d+)?(?://\d+)?)", re.I)
MODIFIER = re.compile(r"([A-Za-z][\w.-]*)=(.*)")


def spf_records(dns_: Dns, name: str) -> list[str]:
    return [x for x in dns_.get(name, "TXT") if IS_SPF.match(x)]


class SpfWalk:
    """Follows an SPF record the way a receiving server does in the worst case, and counts the DNS lookups."""

    def __init__(self, dns_: Dns, r: Report) -> None:
        self.dns, self.r = dns_, r
        self.count, self.empty = 0, []

    def error(self, text: str, fix: str) -> None:
        self.r.add("error", "SPF", text, fix)

    def walk(self, record: str, owner: str, path: tuple[str, ...]) -> list[Term]:
        terms, out, mine = record.split()[1:], [], len(path) == 1
        where = "" if mine else f" (in the record of {owner})"
        ends = next((i for i, t in enumerate(terms) if re.fullmatch(r"[+?~-]?all", t, re.I)), None)
        for i, t in enumerate(terms):
            m = MECHANISM.fullmatch(t)
            mod = None if m else MODIFIER.fullmatch(t)
            if ends is not None and (i > ends or mod and mod[1].lower() == "redirect"):
                if mine:
                    self.r.add("warning", "SPF", f"{t} is ignored, because the record has {terms[ends]}.", f"Put {terms[ends]} at the end and remove what is not needed.")
                continue
            term = Term(t)
            out.append(term)
            if mod:
                if mod[1].lower() == "redirect":
                    self.follow(term, mod[2], path)
                elif mod[1].lower() == "v":
                    self.r.add("warning", "SPF", f"{t} stands in the record twice{where}. It looks like two records pasted together.", "Keep v=spf1 only once, at the beginning.")
                continue                                        # exp= and unknown modifiers do not change the result
            if not m or not self.valid(m):
                self.error(f"{t} is not valid SPF{where}. Receivers reject the whole record because of it.", self.hint(t))
                continue
            kind, name = m[2].lower(), m[3] or owner
            if kind == "include":
                self.follow(term, name, path)
            elif kind in ("a", "mx", "ptr", "exists"):
                term.lookups = 1
                self.count += 1
                if kind == "ptr":
                    self.r.add("warning", "SPF", f"ptr is slow and unreliable, and the SPF standard says not to use it{where}.", "Replace it with ip4: or include:.")
                elif "%" in name:
                    pass                                        # a macro: the name depends on the message, the cost does not
                elif kind == "mx":
                    hosts = self.dns.get(name, "MX")
                    if not hosts:
                        self.empty.append(t)
                    if len(hosts) > 10:
                        self.error(f"{t} points to {len(hosts)} mail servers, more than the 10 that SPF allows{where}.", "List the addresses with ip4: instead.")
                elif not self.dns.get(name, "A") and (kind == "exists" or not self.dns.get(name, "AAAA")):
                    self.empty.append(t)
        return out

    def follow(self, term: Term, name: str, path: tuple[str, ...]) -> None:
        name = name.rstrip(".").lower()
        before = self.count
        self.count += 1
        if "%" in name:
            self.r.spf_lookups_exact = False                    # depends on the message, for example on the sender's address
        elif name in path:
            self.error(f"The record goes in a circle: {' -> '.join((*path, name))}.", f"Remove {term.text}.")
        elif self.count > STOP_AT:
            self.r.spf_lookups_exact = False
        else:
            records = spf_records(self.dns, name)
            if not records:
                if not self.dns.get(name, "TXT"):
                    self.empty.append(term.text)
                self.error(f"{term.text} points to a domain that has no SPF record. Receivers reject the whole record because of it.",
                           f"Check the name with the provider, or remove {term.text}.")
            elif len(records) > 1:
                self.error(f"{term.text} points to a domain with {len(records)} SPF records. Only one is allowed.", "Tell the provider, or remove this part.")
            else:
                term.inside = self.walk(records[0], name, (*path, name))
        term.lookups = self.count - before

    @staticmethod
    def valid(m: re.Match) -> bool:
        kind, value, size = m[2].lower(), m[3], m[4]
        if kind in ("ip4", "ip6"):
            try:
                return ipaddress.ip_network(f"{value}{size}", strict=False).version == int(kind[2])
            except ValueError:
                return False
        if kind == "all":
            return not value and not size
        if kind in ("include", "exists"):
            return bool(value) and not size
        if kind == "ptr":
            return not size
        sizes = re.fullmatch(r"(?:/(\d+))?(?://(\d+))?", size)
        return int(sizes[1] or 0) <= 32 and int(sizes[2] or 0) <= 128

    @staticmethod
    def hint(t: str) -> str:
        low = t.lower()
        if re.match(r"[+?~-]?ip:", low):
            return f"Write ip4:{t.split(':', 1)[1]}"
        if re.match(r"[+?~-]?ip[46]:", low):
            return "Write one address or network, for example ip4:192.0.2.10 or ip4:192.0.2.0/24."
        if re.fullmatch(r"[+?~-]?include:?", low) or low in (":", "include", ","):
            return "Remove the space after the colon, for example include:_spf.example.com."
        if len(re.findall(r"include:|ip4:|ip6:", low)) > 1:
            return "A space is missing between two parts. If the record is split into several strings, put the space inside the quotes."
        if not t.isascii():
            return "There is a special character in it, often a curly quote or a long dash from a text editor. Type the record again."
        if re.match(r"(https?://|[\w-]+\.[\w.-]+$)", low):
            return f"If this is a service that sends for you, write include:{re.sub(r'https?://', '', t).strip('/')}; if it is a server, write a:..."
        return "Check the spelling, or remove this part."


def check_spf(dns_: Dns, r: Report) -> None:
    texts = dns_.get(r.domain, "TXT")
    records = sorted((x for x in texts if IS_SPF.match(x)), key=lambda x: (-len(x), x))      # DNS gives them in random order
    if not records:
        near = next((x for x in texts if re.search(r"spf1|spf2\.0|^\W*include:", x, re.I)), None)
        if near:
            r.add("error", "SPF", f'There is a record that looks like SPF but does not start with v=spf1 and a space, so receivers ignore it: "{near[:80]}"',
                  "Start the record with v=spf1 and a space, without extra quotes.")
        else:
            r.add("error", "SPF", "There is no SPF record. Receivers cannot tell which servers may send mail for the domain.",
                  "Add a TXT record. Your mail provider gives the exact text, for example v=spf1 include:_spf.example.com ~all. If the domain never sends mail: v=spf1 -all")
        return
    if len(records) > 1:
        r.add("error", "SPF", f"There are {len(records)} SPF records. Only one is allowed, and with more than one SPF always fails. The longest one is checked here.",
              "Join them: one v=spf1 at the beginning, all the parts in the middle, one ~all or -all at the end.")
    r.spf = records[0]

    walk = SpfWalk(dns_, r)
    r.spf_terms = walk.walk(r.spf, r.domain, (r.domain,))
    r.spf_lookups = walk.count
    number = f"{'' if r.spf_lookups_exact else 'at least '}{walk.count}"
    if walk.count > MAX_LOOKUPS:
        big = sorted((t for t in r.spf_terms if t.lookups), key=lambda t: -t.lookups)[:3]
        r.add("error", "SPF", f"The record needs {number} DNS lookups. Receivers stop after {MAX_LOOKUPS} and treat SPF as broken.",
              "Remove services you no longer use. The most expensive parts: " + ", ".join(f"{t.text} ({t.lookups})" for t in big) + ".")
    elif walk.count >= MAX_LOOKUPS - 1:
        r.add("warning", "SPF", f"The record needs {number} of {MAX_LOOKUPS} DNS lookups. One more service can break it.", "Remove services you no longer use.")
    elif not r.spf_lookups_exact:
        r.add("note", "SPF", f"The record needs {number} of {MAX_LOOKUPS} DNS lookups. The exact number depends on the message, because the record uses macros (%{{...}}).")
    if walk.empty:
        many = len(walk.empty) > MAX_EMPTY
        r.add("error" if many else "warning", "SPF", f"{plural(len(walk.empty), 'part')} of the record {'points' if len(walk.empty) == 1 else 'point'} to nothing in DNS: {', '.join(walk.empty[:5])}."
              + (f" Receivers may stop after {MAX_EMPTY}." if many else ""), "Remove or correct them.")
    if len(r.spf) > 450:
        r.add("note", "SPF", f"The record is long ({len(r.spf)} characters). Long answers do not fit into one small DNS packet, and some old servers have trouble with that.")

    last = next((t.text.lower() for t in r.spf_terms if re.fullmatch(r"[+?~-]?all", t.text, re.I)), None)
    if last in ("all", "+all"):
        r.add("error", "SPF", f"The record ends with {last}. It allows every server in the world to send mail for the domain.", "Change the end to ~all or -all.")
    elif last == "?all":
        r.add("warning", "SPF", "The record ends with ?all. It says nothing about servers that are not in the list.", "When all your senders are in the list, change the end to ~all or -all.")
    elif last is None and not any(t.text.lower().startswith("redirect=") for t in r.spf_terms):
        r.add("warning", "SPF", "The record does not end with ~all or -all. It says nothing about servers that are not in the list.", "Add ~all at the end.")
    if not any(f.part == "SPF" and f.level in ("error", "warning") for f in r.findings):
        if silent(r):
            r.add("ok", "SPF", "The record says that no server sends mail for the domain.")
        else:
            r.add("ok", "SPF", f"The record is correct and needs {number} of {MAX_LOOKUPS} DNS lookups.")


# ---------------------------------------------------------------- DKIM

def tags(record: str) -> dict[str, str] | None:
    """a=b; c=d => dictionary. None when a part has no =."""
    out = {}
    for part in record.split(";"):
        if part.strip():
            name, eq, value = part.partition("=")
            if not eq or not re.fullmatch(r"\w+", name.strip()):
                return None
            out.setdefault(name.strip().lower(), value.strip())
    return out


def rsa_bits(der: bytes) -> int | None:
    """Length of an RSA key, from SubjectPublicKeyInfo or from a bare RSAPublicKey. None when it is not one."""
    def item(data: bytes, at: int) -> tuple[int, int, int]:
        kind, size, at = data[at], data[at + 1], at + 2
        if size & 0x80:
            n = size & 0x7F
            size, at = int.from_bytes(data[at:at + n], "big"), at + n
        if at + size > len(data):
            raise IndexError
        return kind, at, at + size
    try:
        kind, at, _ = item(der, 0)
        if kind != 0x30:
            return None
        kind, start, end = item(der, at)
        if kind == 0x30:                                        # algorithm, then a bit string that holds the key
            kind, start, end = item(der, end)
            if kind != 0x03:
                return None
            return rsa_bits(der[start + 1:end])
        return int.from_bytes(der[start:end], "big").bit_length() if kind == 0x02 else None
    except IndexError:
        return None


def silent(r: Report) -> bool:
    """The SPF record says that the domain never sends mail."""
    return (r.spf or "").lower().split() == ["v=spf1", "-all"]


def check_key(r: Report, selector: str, record: str) -> None:
    say = lambda level, text, fix="": r.add(level, "DKIM", f"Selector {selector}: {text}", fix)
    again = "Copy the record from your mail provider again, in one piece."
    t = tags(record)
    if t is None or "p" not in t or t.get("v", "DKIM1") != "DKIM1":
        return say("error", "the record is damaged.", again)
    if not t["p"]:
        return say("note", "the key was withdrawn on purpose (empty p=).")
    try:
        key = base64.b64decode(re.sub(r"\s", "", t["p"]), validate=True)
    except (binascii.Error, ValueError):
        return say("error", "the key is damaged.", again)
    kind = t.get("k", "rsa").lower()
    if kind == "ed25519":
        if len(key) != 32:
            return say("error", "the key is damaged.", again)
        size = "ed25519"
    elif kind == "rsa":
        bits = rsa_bits(key)
        if not bits:
            return say("error", "the key is damaged or cut. A long key must be split into strings of at most 255 characters.", again)
        if bits < 1024:
            return say("error", f"the key has only {bits} bits. Receivers ignore keys under 1024 bits.", "Create a new key with 2048 bits.")
        if bits < 2000:
            say("warning", f"the key has {bits} bits. It works, but 2048 is the recommended size.", "Create a new key with 2048 bits when your provider offers it.")
        size = f"{bits} bits"
    else:
        return say("warning", f"unknown key type {kind}.", again)
    if "y" in t.get("t", "").lower().split(":"):
        say("warning", "the key is in test mode (t=y). Receivers may treat the mail as if it was not signed.", "Remove t=y when the tests are done.")
    say("ok", f"there is a working key, {size}.")


def check_dkim(dns_: Dns, r: Report, selectors: list[str], guess: bool) -> None:
    base = f"_domainkey.{r.domain}"
    looks = lambda x: re.search(r"(^|;)\s*(v\s*=\s*DKIM1|p\s*=)", x)
    any_name = {x for x in dns_.get(f"no-such-{secrets.token_hex(4)}.{base}", "TXT")}      # a wildcard answers every name
    for s in selectors:
        found = dns_.get(f"{s}.{base}", "TXT")
        if not found or set(found) <= any_name:
            r.add("error", "DKIM", f"Selector {s}: there is no DKIM record at {s}.{base}.", "Check the selector, or add the record that your mail provider shows.")
            continue
        if len(found) > 1:
            r.add("error", "DKIM", f"Selector {s}: there are {len(found)} records at one name. Only one is allowed.", "Remove the old one.")
        r.dkim[s] = found[0]
        check_key(r, s, found[0])
    if guess:
        for s in SELECTORS:
            if s not in selectors:
                found = [x for x in dns_.get(f"{s}.{base}", "TXT") if looks(x) and x not in any_name]
                if found:
                    r.dkim[s] = found[0]
                    check_key(r, s, found[0])
    if not selectors and not r.dkim and silent(r):
        r.add("ok", "DKIM", "No key was found. The domain says that it sends no mail, so it does not need one.")
    elif not selectors and not r.dkim:
        r.add("note", "DKIM", ("No key was found under the usual names. " if guess else "DKIM was not checked. ") + "This does not mean that there is none: DNS cannot list selectors.",
              "Open a message you sent, find the line DKIM-Signature and the value after s=, then run the check again with --selector.")


# ---------------------------------------------------------------- DMARC

POLICY = {"none": 0, "quarantine": 1, "reject": 2}


def check_dmarc(dns_: Dns, r: Report) -> None:
    labels = r.domain.split(".")
    texts: list[str] = []
    for i in range(len(labels) - 1):                            # the domain itself, then its parents
        name = ".".join(labels[i:])
        texts = [x for x in dns_.get(f"_dmarc.{name}", "TXT") if re.match(r"\s*v\s*=\s*DMARC1", x, re.I)] if i else dns_.get(f"_dmarc.{name}", "TXT")
        records = [x for x in texts if re.match(r"v\s*=\s*DMARC1\s*(;|$)", x)]
        if records or texts and not i:
            break
    else:
        r.add("error", "DMARC", "There is no DMARC record. Nothing tells receivers what to do with mail that only pretends to come from the domain.",
              f"Add a TXT record at _dmarc.{r.domain}: v=DMARC1; p=none; rua=mailto:you@{r.domain}. It only collects reports and blocks nothing. Make it stricter when the reports look right.")
        return
    if not records:
        r.add("error", "DMARC", f'The record at _dmarc.{name} is not valid DMARC, so receivers ignore it: "{texts[0][:80]}"', "It must begin with v=DMARC1; (with the semicolon), for example v=DMARC1; p=none; rua=mailto:...")
        return
    if len(records) > 1:
        r.add("error", "DMARC", f"There are {len(records)} DMARC records at _dmarc.{name}. With more than one, receivers ignore all of them.", "Keep one.")
        return
    r.dmarc, r.dmarc_at = records[0], f"_dmarc.{name}"
    t = tags(r.dmarc)
    if t is None:
        r.add("error", "DMARC", "The record has a part without =. Often a semicolon is missing.", "Separate the parts with semicolons: v=DMARC1; p=none; rua=mailto:...")
        return
    p = t.get("p", "").lower()
    if p not in POLICY:
        r.add("error", "DMARC", f"p={t['p']} is not valid." if "p" in t else "The record has no p=, the part that says what to do. Receivers ignore it, or treat it as p=none.", "Use p=none, p=quarantine or p=reject.")
        return
    parent = name != r.domain
    used = t.get("sp", p).lower() if parent else p
    if used not in POLICY:
        r.add("error", "DMARC", f"sp={t['sp']} is not valid.", "Use sp=none, sp=quarantine or sp=reject.")
        return
    if parent:
        r.add("note", "DMARC", f"The domain has no DMARC record of its own. The one of {name} applies.")
    before = len([f for f in r.findings if f.part == "DMARC" and f.level in ("error", "warning")])
    if used == "none":
        r.add("warning", "DMARC", "The policy is none: receivers send reports, but fake mail is still delivered.", "When the reports show that all your real mail passes, change it to p=quarantine, later to p=reject.")
    if not parent and "sp" in t:
        sp = t["sp"].lower()
        if sp not in POLICY:
            r.add("error", "DMARC", f"sp={t['sp']} is not valid.", "Use sp=none, sp=quarantine or sp=reject.")
        elif POLICY[sp] < POLICY[p]:
            r.add("warning", "DMARC", f"Subdomains are protected less than the domain (sp={sp}, p={p}). Fake mail can use any subdomain.", "Remove sp=, or make it the same as p=.")
    if "pct" in t and used != "none" and t["pct"] != "100":
        r.add("warning", "DMARC", f"pct={t['pct']}: older receivers apply the policy only to a part of the mail, newer ones ignore pct (it was removed in RFC 9989).", "Remove pct=. To test a policy, use p=none or t=y.")
    if t.get("t", "n").lower() == "y" and used != "none":
        r.add("warning", "DMARC", "The record is in test mode (t=y). Newer receivers apply a milder policy than the one written.", "Remove t=y when the tests are done.")
    for tag in ("adkim", "aspf"):
        if tag in t and t[tag].lower() not in ("r", "s"):
            r.add("error", "DMARC", f"{tag}={t[tag]} is not valid.", f"Use {tag}=r, or remove it.")
    if not t.get("rua") and not (silent(r) and used == "reject"):
        r.add("warning", "DMARC", "There is no address for reports (rua). You will not see who sends mail for the domain.", f"Add rua=mailto:you@{r.domain}")
    for tag in ("rua", "ruf"):
        for address in filter(None, (x.strip() for x in t.get(tag, "").split(","))):
            m = re.fullmatch(r"mailto:[^@\s]+@([\w.-]+?)\.?(!\d+[kmgt]?)?", address, re.I)
            if not m:
                r.add("error", "DMARC", f"{tag}={address} is not a valid address.", f"Write it with mailto:, for example {tag}=mailto:you@{r.domain}")
                continue
            to = m[1].lower()
            if to == name or to.endswith("." + name) or name.endswith("." + to):
                continue
            if not any(re.match(r"v\s*=\s*DMARC1", x) for x in dns_.get(f"{name}._report._dmarc.{to}", "TXT")):
                r.add("warning", "DMARC", f"Reports go to {to}, but {to} does not confirm that it accepts them. Receivers may not send them.",
                      f"The owner of {to} must add a TXT record {name}._report._dmarc.{to} with the text v=DMARC1")
    after = len([f for f in r.findings if f.part == "DMARC" and f.level in ("error", "warning")])
    if used != "none":
        what = {"quarantine": "to put fake mail into spam", "reject": "to refuse fake mail"}[used]
        r.add("ok", "DMARC", f"The policy asks receivers {what}{'.' if after == before else ', but see the remarks.'}")


# ---------------------------------------------------------------- all together

def clean_domain(text: str) -> str:
    name = re.sub(r"^https?://|/.*$", "", text.strip(), flags=re.I).rsplit("@", 1)[-1].rstrip(".").lower()
    try:
        name = name.encode("idna").decode()
    except UnicodeError as e:
        raise ValueError(f"{text} is not a domain") from e
    if not re.fullmatch(r"([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}", name) or len(name) > 253:
        raise ValueError(f"{text} is not a domain")
    return name


def check(domain: str, dns_: Dns, selectors: list[str] | None = None, guess: bool = True) -> Report:
    r = Report(clean_domain(domain))
    if not any(dns_.get(r.domain, kind) for kind in ("NS", "SOA", "MX", "TXT", "A", "AAAA")):
        raise ValueError(f"{r.domain} does not exist in DNS")
    for part, work in (("MX", lambda: check_mx(dns_, r)), ("SPF", lambda: check_spf(dns_, r)),
                       ("DKIM", lambda: check_dkim(dns_, r, selectors or [], guess)), ("DMARC", lambda: check_dmarc(dns_, r))):
        try:
            work()
        except DnsTrouble as e:
            r.add("warning", part, f"Not fully checked, the DNS server did not answer ({e}).", "Run the check again later, or with another server: --dns 1.1.1.1")
    return r


MARK = {"error": "ERROR", "warning": "WARNING", "note": "NOTE", "ok": "OK"}


def text(r: Report) -> str:
    out = [r.domain, ""]
    for part, record in (("MX", None), ("SPF", r.spf), ("DKIM", None), ("DMARC", r.dmarc)):
        out.append(part + (f"    {record}" if record else ""))
        for f in sorted((f for f in r.findings if f.part == part), key=lambda f: list(MARK).index(f.level)):
            out.append(f"  {MARK[f.level]:8} {f.text}")
            if f.fix:
                out.append(f"  {'':8} Fix: {f.fix}")
        if part == "SPF" and r.spf_lookups:
            out.append(f"  {'':8} DNS lookups:")
            def tree(terms: list[Term], depth: int) -> None:
                for t in terms:
                    if t.lookups:
                        out.append(f"  {'':8} {'  ' * depth}{t.lookups:3}  {t.text}")
                        tree(t.inside, depth + 1)
            tree(r.spf_terms, 0)
        out.append("")
    n = {level: sum(f.level == level for f in r.findings) for level in MARK}
    out.append(f"{plural(n['error'], 'error')}, {plural(n['warning'], 'warning')}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="email-dns-check", description="Checks SPF, DKIM and DMARC of a domain and explains the result.")
    p.add_argument("domain", nargs="+")
    p.add_argument("--selector", action="append", default=[], metavar="NAME", help="DKIM selector to check; can be repeated")
    p.add_argument("--no-guess", action="store_true", help="do not try the usual DKIM selectors")
    p.add_argument("--dns", action="append", metavar="IP", help="DNS server to ask instead of the one of this computer")
    p.add_argument("--timeout", type=float, default=5.0, help="seconds for one question (default 5)")
    p.add_argument("--json", action="store_true", help="JSON instead of text")
    p.add_argument("--fail-on", choices=["error", "warning", "never"], default="error", help="when the exit code is 1 (default: error)")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    reports, failed = [], False
    for d in a.domain:
        try:
            reports.append(check(d, Dns(a.dns, a.timeout), a.selector, not a.no_guess))
        except (ValueError, DnsTrouble) as e:
            print(f"email-dns-check: {e}", file=sys.stderr)
            failed = True
    if a.json:
        print(json.dumps([asdict(r) for r in reports], indent=2, ensure_ascii=False))
    elif reports:
        print(("\n" + "-" * 60 + "\n").join(text(r) for r in reports))
    levels = {"error": ("error",), "warning": ("error", "warning"), "never": ()}[a.fail_on]
    return 2 if failed else int(any(r.has(*levels) for r in reports))


if __name__ == "__main__":
    sys.exit(main())
