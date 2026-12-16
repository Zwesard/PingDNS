package main

import "strings"

// Server — один DNS-адрес для проверки вместе с данными для подключения.
type Server struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Provider string   `json:"provider"`
	Country  string   `json:"country"`
	IPs      []string `json:"ips"`  // IPv4: основной (тестируется) и запасной
	IPv6     []string `json:"ipv6"` // только для справки
	DoT      string   `json:"dot"`  // имя хоста для DNS-over-TLS (порт 853)
	DoH      string   `json:"doh"`  // URL для DNS-over-HTTPS
	Tags     []string `json:"tags"` // ads, malware, family, geo, ru
	Port     int      `json:"port"`
	DoTPort  int      `json:"dotPort,omitempty"`
	DoHPort  int      `json:"dohPort,omitempty"`
	System   bool     `json:"system,omitempty"`
	Custom   bool     `json:"custom,omitempty"`
}

func mk(name, prov, cc, ips, v6, dot, doh, tags string) Server {
	s := Server{Name: name, Provider: prov, Country: cc, DoT: dot, DoH: doh, Port: 53}
	s.IPs = strings.Fields(ips)
	s.IPv6 = strings.Fields(v6)
	s.Tags = strings.Fields(tags)
	s.ID = s.IPs[0]
	return s
}

// Список собран из публичных списков DNS-серверов и официальных страниц провайдеров.
func defaultServers() []Server {
	return []Server{
		mk("Cloudflare", "Cloudflare", "US", "1.1.1.1 1.0.0.1", "2606:4700:4700::1111 2606:4700:4700::1001", "one.one.one.one", "https://cloudflare-dns.com/dns-query", ""),
		mk("Cloudflare Security", "Cloudflare", "US", "1.1.1.2 1.0.0.2", "2606:4700:4700::1112 2606:4700:4700::1002", "security.cloudflare-dns.com", "https://security.cloudflare-dns.com/dns-query", "malware"),
		mk("Cloudflare Family", "Cloudflare", "US", "1.1.1.3 1.0.0.3", "2606:4700:4700::1113 2606:4700:4700::1003", "family.cloudflare-dns.com", "https://family.cloudflare-dns.com/dns-query", "malware family"),
		mk("Google Public DNS", "Google", "US", "8.8.8.8 8.8.4.4", "2001:4860:4860::8888 2001:4860:4860::8844", "dns.google", "https://dns.google/dns-query", ""),
		mk("Quad9", "Quad9", "CH", "9.9.9.9 149.112.112.112", "2620:fe::fe 2620:fe::9", "dns.quad9.net", "https://dns.quad9.net/dns-query", "malware"),
		mk("Quad9 без фильтра", "Quad9", "CH", "9.9.9.10 149.112.112.10", "2620:fe::10 2620:fe::fe:10", "dns10.quad9.net", "https://dns10.quad9.net/dns-query", ""),
		mk("OpenDNS Home", "Cisco", "US", "208.67.222.222 208.67.220.220", "2620:119:35::35 2620:119:53::53", "", "https://doh.opendns.com/dns-query", ""),
		mk("OpenDNS FamilyShield", "Cisco", "US", "208.67.222.123 208.67.220.123", "", "", "https://doh.familyshield.opendns.com/dns-query", "malware family"),
		mk("AdGuard DNS", "AdGuard", "CY", "94.140.14.14 94.140.15.15", "2a10:50c0::ad1:ff 2a10:50c0::ad2:ff", "dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query", "ads malware"),
		mk("AdGuard без фильтра", "AdGuard", "CY", "94.140.14.140 94.140.14.141", "2a10:50c0::1:ff 2a10:50c0::2:ff", "unfiltered.adguard-dns.com", "https://unfiltered.adguard-dns.com/dns-query", ""),
		mk("AdGuard Family", "AdGuard", "CY", "94.140.14.15 94.140.15.16", "2a10:50c0::bad1:ff 2a10:50c0::bad2:ff", "family.adguard-dns.com", "https://family.adguard-dns.com/dns-query", "ads malware family"),
		mk("CleanBrowsing Security", "CleanBrowsing", "US", "185.228.168.9 185.228.169.9", "2a0d:2a00:1::2 2a0d:2a00:2::2", "security-filter-dns.cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/security-filter/", "malware"),
		mk("CleanBrowsing Family", "CleanBrowsing", "US", "185.228.168.168 185.228.169.168", "2a0d:2a00:1:: 2a0d:2a00:2::", "family-filter-dns.cleanbrowsing.org", "https://doh.cleanbrowsing.org/doh/family-filter/", "malware family"),
		mk("Control D", "Control D", "CA", "76.76.2.0 76.76.10.0", "2606:1a40:: 2606:1a40:1::", "p0.freedns.controld.com", "https://freedns.controld.com/p0", ""),
		mk("DNS.SB", "DNS.SB", "DE", "185.222.222.222 45.11.45.11", "2a09:: 2a11::", "dot.sb", "https://doh.dns.sb/dns-query", ""),
		mk("Mullvad", "Mullvad", "SE", "194.242.2.2", "2a07:e340::2", "dns.mullvad.net", "https://dns.mullvad.net/dns-query", ""),
		mk("Яндекс.DNS Базовый", "Яндекс", "RU", "77.88.8.8 77.88.8.1", "2a02:6b8::feed:0ff 2a02:6b8:0:1::feed:0ff", "common.dot.dns.yandex.net", "https://common.dot.dns.yandex.net/dns-query", "ru"),
		mk("Яндекс.DNS Безопасный", "Яндекс", "RU", "77.88.8.88 77.88.8.2", "2a02:6b8::feed:bad 2a02:6b8:0:1::feed:bad", "safe.dot.dns.yandex.net", "https://safe.dot.dns.yandex.net/dns-query", "ru malware"),
		mk("Яндекс.DNS Семейный", "Яндекс", "RU", "77.88.8.7 77.88.8.3", "2a02:6b8::feed:a11 2a02:6b8:0:1::feed:a11", "family.dot.dns.yandex.net", "https://family.dot.dns.yandex.net/dns-query", "ru malware family"),
		mk("SkyDNS", "SkyDNS", "RU", "193.58.251.251", "", "", "", "ru malware"),
		mk("Comss.one DNS", "Comss.one", "RU", "83.220.169.155 212.109.195.93", "", "dns.comss.one", "https://dns.comss.one/dns-query", "ru ads malware"),
		mk("XBOX-DNS", "XBOX-DNS", "RU", "111.88.96.50 111.88.96.51", "", "xbox-dns.ru", "https://xbox-dns.ru/dns-query", "ru geo"),
		mk("Level 3", "Lumen", "US", "4.2.2.1 4.2.2.2", "", "", "", ""),
		mk("Verisign", "Verisign", "US", "64.6.64.6 64.6.65.6", "2620:74:1b::1:1 2620:74:1c::2:2", "", "", ""),
		mk("UltraDNS", "Neustar", "US", "156.154.70.1 156.154.71.1", "2610:a1:1018::1 2610:a1:1019::1", "", "", ""),
		mk("Comodo Secure DNS", "Sectigo", "US", "8.26.56.26 8.20.247.20", "", "", "", "malware"),
		mk("DNS.WATCH", "DNS.WATCH", "DE", "84.200.69.80 84.200.70.40", "2001:1608:10:25::1c04:b12f 2001:1608:10:25::9249:d69b", "", "", ""),
		mk("Hurricane Electric", "HE.net", "US", "74.82.42.42", "2001:470:20::2", "", "", ""),
		mk("SafeDNS", "SafeDNS", "US", "195.46.39.39 195.46.39.40", "", "", "", "malware"),
		mk("UncensoredDNS", "censurfridns", "DK", "91.239.100.100 89.233.43.71", "2001:67c:28a4:: 2a01:3a0:53:53::", "anycast.uncensoreddns.org", "", ""),
		mk("LibreDNS", "LibreDNS", "DE", "116.202.176.26", "", "dot.libredns.gr", "https://doh.libredns.gr/dns-query", ""),
		mk("Digitale Gesellschaft", "Dig. Gesellschaft", "CH", "185.95.218.42 185.95.218.43", "2a02:1205:34d5:5070:b26e:bfff:fe1d:e19b 2a02:1205:34d5:8070:b26e:bfff:fe1d:e19b", "dns.digitale-gesellschaft.ch", "https://dns.digitale-gesellschaft.ch/dns-query", ""),
		mk("CZ.NIC ODVR", "CZ.NIC", "CZ", "193.17.47.1 185.43.135.1", "2001:148f:ffff::1 2001:148f:fffe::1", "odvr.nic.cz", "https://odvr.nic.cz/doh", ""),
		mk("Quad101 TWNIC", "TWNIC", "TW", "101.101.101.101 101.102.103.104", "2001:de4::101 2001:de4::102", "dns.twnic.tw", "https://dns.twnic.tw/dns-query", ""),
		mk("AliDNS", "Alibaba", "CN", "223.5.5.5 223.6.6.6", "2400:3200::1 2400:3200:baba::1", "dns.alidns.com", "https://dns.alidns.com/dns-query", ""),
		mk("DNSPod Public DNS", "Tencent", "CN", "119.29.29.29 182.254.116.116", "", "dot.pub", "https://doh.pub/dns-query", ""),
	}
}

func hasTag(s Server, t string) bool {
	for _, x := range s.Tags {
		if x == t {
			return true
		}
	}
	return false
}
