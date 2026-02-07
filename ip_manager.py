"""
IP Management Module for N45 IDS
Handles IP whitelist and blacklist functionality
"""

import ipaddress
from typing import List, Tuple, Optional
from config_loader import config


class IPManager:
    """Manages IP whitelist and blacklist"""

    def __init__(self):
        self.reload()

    def reload(self):
        """Reload IP lists from config"""
        ip_config = config.get_section('ip_management')

        # Whitelist
        self.whitelist_enabled = ip_config.get('whitelist', {}).get('enabled', False)
        self.whitelist = self._parse_ip_list(ip_config.get('whitelist', {}).get('ips', []))

        # Blacklist
        self.blacklist_enabled = ip_config.get('blacklist', {}).get('enabled', False)
        self.blacklist = self._parse_ip_list(ip_config.get('blacklist', {}).get('ips', []))

        # Runtime additions (not persisted)
        self.runtime_whitelist = set()
        self.runtime_blacklist = set()

    def _parse_ip_list(self, ip_strings: List[str]) -> List:
        """Parse IP strings into ipaddress objects"""
        parsed = []
        for ip_str in ip_strings:
            try:
                ip_str = ip_str.strip()
                if '/' in ip_str:
                    # It's a network (CIDR notation)
                    parsed.append(ipaddress.ip_network(ip_str, strict=False))
                else:
                    # Single IP
                    parsed.append(ipaddress.ip_address(ip_str))
            except ValueError as e:
                print(f"[IP Manager] Invalid IP/network: {ip_str} - {e}")
        return parsed

    def _ip_in_list(self, ip: str, ip_list: List, runtime_set: set) -> bool:
        """Check if IP is in a list (supports CIDR)"""
        try:
            check_ip = ipaddress.ip_address(ip)

            # Check runtime set first
            if ip in runtime_set:
                return True

            # Check configured list
            for entry in ip_list:
                if isinstance(entry, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                    if check_ip in entry:
                        return True
                elif check_ip == entry:
                    return True

            return False
        except ValueError:
            return False

    def is_whitelisted(self, ip: str) -> bool:
        """Check if IP is whitelisted"""
        if not self.whitelist_enabled and not self.runtime_whitelist:
            return False
        return self._ip_in_list(ip, self.whitelist, self.runtime_whitelist)

    def is_blacklisted(self, ip: str) -> bool:
        """Check if IP is blacklisted"""
        if not self.blacklist_enabled and not self.runtime_blacklist:
            return False
        return self._ip_in_list(ip, self.blacklist, self.runtime_blacklist)

    def check_ip(self, ip: str) -> Tuple[str, Optional[str]]:
        """
        Check IP status
        Returns: (status, reason)
        - ('whitelist', 'IP is whitelisted') - skip analysis
        - ('blacklist', 'IP is blacklisted') - auto-flag as threat
        - ('normal', None) - process normally
        """
        if self.is_whitelisted(ip):
            return ('whitelist', 'IP is whitelisted - trusted source')
        if self.is_blacklisted(ip):
            return ('blacklist', 'IP is blacklisted - known threat')
        return ('normal', None)

    def add_to_whitelist(self, ip: str) -> bool:
        """Add IP to runtime whitelist"""
        try:
            ipaddress.ip_address(ip)
            self.runtime_whitelist.add(ip)
            # Remove from blacklist if present
            self.runtime_blacklist.discard(ip)
            return True
        except ValueError:
            return False

    def add_to_blacklist(self, ip: str) -> bool:
        """Add IP to runtime blacklist"""
        try:
            ipaddress.ip_address(ip)
            self.runtime_blacklist.add(ip)
            # Remove from whitelist if present
            self.runtime_whitelist.discard(ip)
            return True
        except ValueError:
            return False

    def remove_from_whitelist(self, ip: str) -> bool:
        """Remove IP from runtime whitelist"""
        if ip in self.runtime_whitelist:
            self.runtime_whitelist.discard(ip)
            return True
        return False

    def remove_from_blacklist(self, ip: str) -> bool:
        """Remove IP from runtime blacklist"""
        if ip in self.runtime_blacklist:
            self.runtime_blacklist.discard(ip)
            return True
        return False

    def get_lists(self) -> dict:
        """Get current whitelist and blacklist"""
        return {
            'whitelist': {
                'enabled': self.whitelist_enabled or bool(self.runtime_whitelist),
                'configured': [str(ip) for ip in self.whitelist],
                'runtime': list(self.runtime_whitelist)
            },
            'blacklist': {
                'enabled': self.blacklist_enabled or bool(self.runtime_blacklist),
                'configured': [str(ip) for ip in self.blacklist],
                'runtime': list(self.runtime_blacklist)
            }
        }


# Singleton instance
ip_manager = IPManager()
