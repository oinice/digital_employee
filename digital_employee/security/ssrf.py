"""SSRFGuard - SSRF（Server-Side Request Forgery）防护。

拦截对内网地址和云厂商 Metadata 端点的访问请求。

拦截规则：
- 127.0.0.0/8     (loopback)
- 10.0.0.0/8       (内网 A 类)
- 172.16.0.0/12    (内网 B 类)
- 192.168.0.0/16   (内网 C 类)
- 169.254.0.0/16   (云厂商 metadata 接口 - AWS/GCP/Azure IMDS)
- 0.0.0.0/8        (保留地址)
- ::1              (IPv6 loopback)
- fc00::/7         (IPv6 内网)
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse


# --- 被拦截的 IP 范围 ---
BLOCKED_IPV4_RANGES = [
    ipaddress.ip_network("127.0.0.0/8"),     # Loopback
    ipaddress.ip_network("10.0.0.0/8"),       # Private A
    ipaddress.ip_network("172.16.0.0/12"),    # Private B
    ipaddress.ip_network("192.168.0.0/16"),   # Private C
    ipaddress.ip_network("169.254.0.0/16"),   # Cloud Metadata (IMDS)
    ipaddress.ip_network("0.0.0.0/8"),        # Reserved
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
    ipaddress.ip_network("240.0.0.0/4"),      # Reserved (Class E)
]

BLOCKED_IPV6_RANGES = [
    ipaddress.ip_network("::1/128"),          # IPv6 Loopback
    ipaddress.ip_network("fc00::/7"),         # IPv6 Unique Local
    ipaddress.ip_network("fe80::/10"),        # IPv6 Link Local
]

# 被拦截的内网域名（防 DNS rebinding）
BLOCKED_DOMAINS = [
    "metadata.google.internal",   # GCP
    "169.254.169.254",            # AWS / Azure IMDS IP
    "metadata.tencentyun.com",    # 腾讯云
    "100.100.100.200",            # 阿里云 IMDS
]


@dataclass
class URLValidationResult:
    """URL 验证结果。"""
    is_safe: bool
    url: str
    reason: str = ""
    resolved_ip: Optional[str] = None


class SSRFGuard:
    """SSRF 防护守卫。

    对所有 web_search / browser_navigate 请求强制执行 URL/IP 校验。
    """

    def __init__(self, additional_blocked_ranges: Optional[list[str]] = None) -> None:
        """初始化 SSRF 守卫。

        Args:
            additional_blocked_ranges: 额外的 CIDR 范围（用户自定义）
        """
        self._blocked_ipv4 = list(BLOCKED_IPV4_RANGES)
        self._blocked_ipv6 = list(BLOCKED_IPV6_RANGES)
        self._blocked_domains = list(BLOCKED_DOMAINS)

        if additional_blocked_ranges:
            for cidr in additional_blocked_ranges:
                try:
                    net = ipaddress.ip_network(cidr)
                    if net.version == 4:
                        self._blocked_ipv4.append(net)
                    else:
                        self._blocked_ipv6.append(net)
                except ValueError:
                    pass

    def validate_url(self, url: str) -> URLValidationResult:
        """验证 URL 是否安全（非内网地址）。

        Args:
            url: 要验证的 URL

        Returns:
            URLValidationResult 包含验证结果
        """
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname

            if not hostname:
                return URLValidationResult(is_safe=False, url=url, reason="URL 缺少主机名")

            # 检查被拦截的域名（IP 形式的 metadata 地址）
            if hostname in self._blocked_domains:
                return URLValidationResult(
                    is_safe=False, url=url,
                    reason=f"域名/IP 在拦截列表中: {hostname}",
                )

            # 解析主机名是否为 IP
            try:
                ip = ipaddress.ip_address(hostname)
                return self._validate_ip(ip, url)
            except ValueError:
                pass

            # DNS 解析
            import socket
            try:
                resolved_ip = socket.getaddrinfo(hostname, None)[0][4][0]
                ip = ipaddress.ip_address(resolved_ip)
                result = self._validate_ip(ip, url)
                result.resolved_ip = resolved_ip
                return result
            except (socket.gaierror, IndexError, OSError):
                return URLValidationResult(
                    is_safe=False, url=url,
                    reason=f"DNS 解析失败: {hostname}",
                )

        except Exception as e:
            return URLValidationResult(is_safe=False, url=url, reason=f"URL 解析失败: {e}")

    def _validate_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, url: str) -> URLValidationResult:
        """检查 IP 是否在被拦截范围内。"""
        ranges = self._blocked_ipv4 if ip.version == 4 else self._blocked_ipv6

        for blocked_range in ranges:
            if ip in blocked_range:
                return URLValidationResult(
                    is_safe=False, url=url,
                    reason=f"IP {ip} 在拦截范围内: {blocked_range}",
                    resolved_ip=str(ip),
                )

        return URLValidationResult(
            is_safe=True, url=url,
            reason=f"IP {ip} 不在拦截范围内",
            resolved_ip=str(ip),
        )

    def add_blocked_range(self, cidr: str) -> bool:
        """动态添加拦截范围。"""
        try:
            net = ipaddress.ip_network(cidr)
            if net.version == 4:
                self._blocked_ipv4.append(net)
            else:
                self._blocked_ipv6.append(net)
            return True
        except ValueError:
            return False

    def add_blocked_domain(self, domain: str) -> None:
        """添加拦截域名。"""
        if domain not in self._blocked_domains:
            self._blocked_domains.append(domain)


# 模块级便捷函数
_global_guard = SSRFGuard()


def is_safe_url(url: str) -> bool:
    """快捷函数：检查 URL 是否安全。"""
    return _global_guard.validate_url(url).is_safe


def validate_url(url: str) -> URLValidationResult:
    """快捷函数：验证 URL 并返回详细结果。"""
    return _global_guard.validate_url(url)


def block_url_reason(url: str) -> str:
    """快捷函数：获取 URL 被拦截的原因（如果安全则返回空字符串）。"""
    result = _global_guard.validate_url(url)
    return "" if result.is_safe else result.reason
