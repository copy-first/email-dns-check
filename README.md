# email-dns-check

Checks the SPF, DKIM and DMARC records of a domain and explains in plain words what is wrong and how to fix it.

Wrong records are a common reason why mail lands in spam, and why strangers can send mail in your name. This tool reads public DNS only. It sends no mail and contacts no mail server.

## Quick start

Needs Python 3.11 or newer.

```
pip install git+https://github.com/copy-first/email-dns-check
email-dns-check example.com
```

DKIM keys have names, called selectors, and DNS cannot list them. The tool tries about 50 usual names. To check yours, open a message you sent, find `DKIM-Signature` in its source and take the value after `s=`:

```
email-dns-check example.com --selector google
```

## What it prints

A real run on a live domain:

```
example.com

MX
  OK       The domain says that it does not receive mail (null MX).

SPF    v=spf1 -all
  OK       The record says that no server sends mail for the domain.

DKIM
  OK       No key was found. The domain says that it sends no mail, so it does not need one.

DMARC    v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s
  OK       The policy asks receivers to refuse fake mail.

0 errors, 0 warnings
```

A broken domain, made up for the tests of this repository:

```
shop.example

MX
  OK       Mail for the domain goes to mx.shop.example.

SPF    v=spf1 mx include:mail-service.example ~all
  ERROR    There are 2 SPF records. Only one is allowed, and with more than one SPF always fails. The longest one is checked here.
           Fix: Join them: one v=spf1 at the beginning, all the parts in the middle, one ~all or -all at the end.
           DNS lookups:
             1  mx
             3  include:mail-service.example
               1  include:eu.mail-service.example
               1  include:us.mail-service.example

DKIM
  WARNING  Selector s1: the key has 1024 bits. It works, but 2048 is the recommended size.
           Fix: Create a new key with 2048 bits when your provider offers it.
  OK       Selector s1: there is a working key, 1024 bits.

DMARC
  ERROR    The record at _dmarc.shop.example is not valid DMARC, so receivers ignore it: "v=DMARC1 p=none"
           Fix: It must begin with v=DMARC1; (with the semicolon), for example v=DMARC1; p=none; rua=mailto:...

2 errors, 1 warning
```

## Options

| Option | What it does |
|---|---|
| `--selector NAME` | Check this DKIM selector. Can be repeated |
| `--no-guess` | Do not try the usual selectors |
| `--dns 1.1.1.1` | Ask this DNS server instead of the one your computer uses |
| `--json` | JSON for scripts |
| `--fail-on error\|warning\|never` | When the exit code is 1. The default is `error` |

Exit codes: 0 nothing found, 1 problems found, 2 the domain does not exist or DNS did not answer.

## What it checks

- **SPF:** no record or more than one, spelling mistakes, the limit of 10 DNS lookups with a list of what uses them, parts that point to nothing, circles, parts after `all`, an open or missing ending.
- **DKIM:** missing or damaged key, key length, test mode, withdrawn keys.
- **DMARC:** no record or more than one, a missing semicolon, unknown policy, weaker rules for subdomains, report addresses, and the permission that a report address on another domain needs.

## Limits

- It checks records, not messages. Correct records do not prove that your mail is signed or that it passes. For that, send a message to yourself and read the `Authentication-Results` line.
- "No key was found" does not mean that there is no key, only that it has an unusual name.
- The SPF lookup number is the worst case. A receiver stops at the first match, so for one message it can be lower. When an `include:` uses macros, the tool says "at least".
- It does not check blocklists, reverse DNS, TLS, MTA-STS or BIMI.
- For a subdomain without its own DMARC record, the tool takes the nearest parent that has one, as RFC 9989 says. Older receivers use a list of public suffixes instead. The result differs only for unusual domains.
- If DNS does not answer, the tool says "not fully checked". It never reports that as a missing record.

## Tests

```
pip install -e ".[test]"
python -m pytest
```

98 tests with made-up DNS answers. No test uses the network.

Before the first release, the SPF lookup count for ten large public domains was compared with the [checkdmarc](https://github.com/domainaware/checkdmarc) library. All ten numbers were the same.

## License

MIT
