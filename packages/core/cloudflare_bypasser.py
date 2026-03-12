"""
SentinelScope - Cloudflare Bypasser Module
Advanced techniques for detecting and bypassing Cloudflare protection
"""

from __future__ import annotations

import httpx
import asyncio
from typing import Dict, List, Optional
import logging

logger = logging.getLogger(__name__)


class CloudflareBypasser:
    """
    Advanced Cloudflare detection and bypass module.
    Implements multiple techniques to bypass Cloudflare protection.
    """

    def __init__(self, timeout: int = 15):
        self.timeout = timeout
        self.cloudflare_detected = False
        self.bypass_successful = False
        self.bypass_method = None

    async def detect_cloudflare(self, target_url: str) -> bool:
        """Detect if target is protected by Cloudflare"""
        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                response = await client.get(target_url)

                # Cloudflare indicators
                cf_indicators = [
                    "CF-Ray",
                    "CF-Cache-Status",
                    "cf_clearance",
                    "Server: cloudflare",
                ]

                for indicator in cf_indicators:
                    if indicator in response.headers or indicator.lower() in str(response.headers).lower():
                        self.cloudflare_detected = True
                        logger.info(f"🔴 Cloudflare detectado: {indicator}")
                        return True

                # Check for Cloudflare error pages
                if "Just a moment" in response.text or "Checking your browser" in response.text:
                    self.cloudflare_detected = True
                    logger.info("🔴 Cloudflare detectado: Challenge page")
                    return True

                return False

        except Exception as e:
            logger.error(f"Erro ao detectar Cloudflare: {str(e)}")
            return False

    async def bypass_user_agent(self, target_url: str) -> bool:
        """Bypass via User-Agent manipulation"""
        user_agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "curl/7.64.1",
            "Wget/1.20.3",
            "python-requests/2.28.0",
            "Go-http-client/1.1",
        ]

        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                for ua in user_agents:
                    try:
                        response = await client.get(
                            target_url,
                            headers={"User-Agent": ua}
                        )

                        if response.status_code == 200 and len(response.text) > 1000:
                            self.bypass_successful = True
                            self.bypass_method = f"User-Agent: {ua}"
                            logger.info(f"✅ Bypass bem-sucedido: User-Agent")
                            return True

                    except:
                        pass

        except Exception as e:
            logger.error(f"Erro em bypass_user_agent: {str(e)}")

        return False

    async def bypass_headers(self, target_url: str) -> bool:
        """Bypass via header manipulation"""
        header_combinations = [
            {"CF-Connecting-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1"},
            {"X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "https"},
            {"X-Real-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1"},
            {"CF-Connecting-IP": "1.1.1.1"},
            {"X-Client-IP": "127.0.0.1"},
            {"X-Originating-IP": "[127.0.0.1]"},
        ]

        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                for headers in header_combinations:
                    try:
                        response = await client.get(target_url, headers=headers)

                        if response.status_code == 200 and len(response.text) > 1000:
                            self.bypass_successful = True
                            self.bypass_method = f"Headers: {list(headers.keys())}"
                            logger.info(f"✅ Bypass bem-sucedido: Headers")
                            return True

                    except:
                        pass

        except Exception as e:
            logger.error(f"Erro em bypass_headers: {str(e)}")

        return False

    async def bypass_cloudflare_ips(self, target_url: str) -> bool:
        """Bypass via Cloudflare IP spoofing"""
        cloudflare_ips = [
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "104.16.0.0/12",
            "108.162.192.0/18",
            "131.0.72.0/22",
            "141.101.64.0/18",
            "162.125.18.0/23",
            "162.158.0.0/15",
            "172.64.0.0/13",
            "173.245.48.0/20",
            "188.114.96.0/20",
            "190.93.240.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
        ]

        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                for ip_range in cloudflare_ips[:3]:  # Test first 3
                    ip = ip_range.split("/")[0]
                    try:
                        response = await client.get(
                            target_url,
                            headers={"X-Forwarded-For": ip}
                        )

                        if response.status_code == 200 and len(response.text) > 1000:
                            self.bypass_successful = True
                            self.bypass_method = f"Cloudflare IP: {ip}"
                            logger.info(f"✅ Bypass bem-sucedido: Cloudflare IP")
                            return True

                    except:
                        pass

        except Exception as e:
            logger.error(f"Erro em bypass_cloudflare_ips: {str(e)}")

        return False

    async def bypass_path_traversal(self, target_url: str) -> bool:
        """Bypass via path traversal"""
        paths = [
            "/index.php",
            "/index.html",
            "/admin/index.php",
            "/?__proto__=1",
            "/?constructor=1",
        ]

        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                for path in paths:
                    try:
                        response = await client.get(target_url + path)

                        if response.status_code == 200 and len(response.text) > 1000:
                            self.bypass_successful = True
                            self.bypass_method = f"Path traversal: {path}"
                            logger.info(f"✅ Bypass bem-sucedido: Path traversal")
                            return True

                    except:
                        pass

        except Exception as e:
            logger.error(f"Erro em bypass_path_traversal: {str(e)}")

        return False

    async def bypass_encoding(self, target_url: str) -> bool:
        """Bypass via encoding techniques"""
        encodings = [
            target_url,
            target_url.replace("https://", "http://"),
            target_url + "?__proto__=1",
            target_url + "?constructor=1",
        ]

        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                for url in encodings:
                    try:
                        response = await client.get(url)

                        if response.status_code == 200 and len(response.text) > 1000:
                            self.bypass_successful = True
                            self.bypass_method = f"Encoding: {url}"
                            logger.info(f"✅ Bypass bem-sucedido: Encoding")
                            return True

                    except:
                        pass

        except Exception as e:
            logger.error(f"Erro em bypass_encoding: {str(e)}")

        return False

    async def bypass_http_methods(self, target_url: str) -> bool:
        """Bypass via alternative HTTP methods"""
        methods = ["HEAD", "OPTIONS", "TRACE", "CONNECT"]

        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                for method in methods:
                    try:
                        response = await client.request(method, target_url)

                        if response.status_code in [200, 204]:
                            self.bypass_successful = True
                            self.bypass_method = f"HTTP Method: {method}"
                            logger.info(f"✅ Bypass bem-sucedido: HTTP Method {method}")
                            return True

                    except:
                        pass

        except Exception as e:
            logger.error(f"Erro em bypass_http_methods: {str(e)}")

        return False

    async def bypass_cache_busting(self, target_url: str) -> bool:
        """Bypass via cache busting"""
        try:
            async with httpx.AsyncClient(verify=False, timeout=self.timeout) as client:
                for i in range(5):
                    try:
                        response = await client.get(
                            target_url + f"?cache_bust={i}",
                            headers={"Cache-Control": "no-cache"}
                        )

                        if response.status_code == 200 and len(response.text) > 1000:
                            self.bypass_successful = True
                            self.bypass_method = f"Cache busting: {i}"
                            logger.info(f"✅ Bypass bem-sucedido: Cache busting")
                            return True

                    except:
                        pass

        except Exception as e:
            logger.error(f"Erro em bypass_cache_busting: {str(e)}")

        return False

    async def run_all_bypass_techniques(self, target_url: str) -> Dict:
        """Execute all bypass techniques"""
        logger.info("🔴 Iniciando detecção e bypass de Cloudflare...")

        # Detectar Cloudflare
        cf_detected = await self.detect_cloudflare(target_url)

        if not cf_detected:
            logger.info("✅ Cloudflare não detectado")
            return {
                "cloudflare_detected": False,
                "bypass_successful": False,
                "bypass_method": None
            }

        logger.info("🔴 Cloudflare detectado, tentando bypass...")

        # Tentar todas as técnicas de bypass
        bypass_techniques = [
            self.bypass_user_agent,
            self.bypass_headers,
            self.bypass_cloudflare_ips,
            self.bypass_path_traversal,
            self.bypass_encoding,
            self.bypass_http_methods,
            self.bypass_cache_busting,
        ]

        for technique in bypass_techniques:
            if await technique(target_url):
                logger.info(f"✅ Bypass bem-sucedido: {self.bypass_method}")
                break

        return {
            "cloudflare_detected": self.cloudflare_detected,
            "bypass_successful": self.bypass_successful,
            "bypass_method": self.bypass_method
        }
