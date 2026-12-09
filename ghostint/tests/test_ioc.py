import pytest

from app.ioc import defang_value, parse_ioc


def test_ipv4():
    i = parse_ioc("185.220.101.4")
    assert (i.type, i.subtype, i.value) == ("ip", "ipv4", "185.220.101.4")


def test_ipv6():
    assert parse_ioc("2606:4700:4700::1111").type == "ip"


def test_private_ip_rejected():
    for ip in ("10.0.0.5", "192.168.1.10", "127.0.0.1"):
        with pytest.raises(ValueError, match="privado"):
            parse_ioc(ip)


def test_hashes():
    assert parse_ioc("d41d8cd98f00b204e9800998ecf8427e").subtype == "md5"
    assert parse_ioc("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709").value == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    assert parse_ioc("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855").subtype == "sha256"


def test_domain_lowercase_and_trailing_dot():
    assert parse_ioc("Evil-Domain.COM.").value == "evil-domain.com"


def test_url():
    i = parse_ioc("HTTP://Evil.com/Payload.exe?x=1")
    assert i.type == "url" and i.value == "http://evil.com/Payload.exe?x=1"
    assert i.host == "evil.com"


def test_refang():
    assert parse_ioc("hxxps://evil[.]com/a").value == "https://evil.com/a"
    assert parse_ioc("185[.]220[.]101[.]4").value == "185.220.101.4"
    assert parse_ioc("evil(.)com").type == "domain"


def test_url_without_scheme():
    assert parse_ioc("evil.com/login.php").type == "url"


@pytest.mark.parametrize("bad", ["", "   ", "banana", "abc123", "ftp//x"])
def test_invalid(bad):
    with pytest.raises(ValueError):
        parse_ioc(bad)


def test_defang():
    assert defang_value("http://evil.com/a", "url") == "hxxp[://]evil[.]com/a"
    assert defang_value("1.2.3.4", "ip") == "1[.]2[.]3[.]4"
    assert defang_value("abcd", "hash") == "abcd"
