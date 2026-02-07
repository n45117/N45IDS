"""
Configuration Loader for N45 IDS
Loads settings from config.yaml with defaults
"""

import os
import yaml
from typing import Any, Dict, List, Optional

DEFAULT_CONFIG = {
    'server': {
        'host': '0.0.0.0',
        'port': 5000,
        'debug': True,
        'use_reloader': False
    },
    'security': {
        'session_timeout_hours': 8,
        'max_login_attempts': 5,
        'lockout_duration_minutes': 15,
        'csrf_enabled': True,
        'rate_limit': {
            'enabled': True,
            'login': '5 per minute',
            'api': '60 per minute',
            'export': '10 per minute'
        }
    },
    'capture': {
        'idle_timeout': 120,
        'active_timeout': 3600,
        'max_flows_history': 10000,
        'max_alerts_history': 5000
    },
    'models': {
        'path': './models',
        'verify_integrity': True
    },
    'notifications': {
        'enabled': False,
        'email': {
            'enabled': False,
            'smtp_server': '',
            'smtp_port': 587,
            'use_tls': True,
            'username': '',
            'password': '',
            'from_address': '',
            'to_addresses': []
        },
        'webhook': {
            'enabled': False,
            'url': '',
            'type': 'generic'
        },
        'notify_on': ['critical', 'high']
    },
    'ip_management': {
        'whitelist': {
            'enabled': False,
            'ips': []
        },
        'blacklist': {
            'enabled': False,
            'ips': []
        }
    },
    'export': {
        'max_rows': 50000,
        'include_features': False
    },
    'logging': {
        'level': 'INFO',
        'file': 'ids.log',
        'max_size_mb': 10,
        'backup_count': 5
    }
}


class Config:
    """Configuration manager for IDS"""

    _instance = None
    _config: Dict[str, Any] = {}

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._load_config()
        return cls._instance

    def _load_config(self):
        """Load configuration from file with defaults"""
        config_path = os.path.join(os.path.dirname(__file__), 'config.yaml')

        # Start with defaults
        self._config = DEFAULT_CONFIG.copy()

        # Load from file if exists
        if os.path.exists(config_path):
            try:
                with open(config_path, 'r') as f:
                    file_config = yaml.safe_load(f) or {}
                self._deep_merge(self._config, file_config)
                print(f"Configuration loaded from {config_path}")
            except Exception as e:
                print(f"Warning: Could not load config.yaml: {e}")
                print("Using default configuration")
        else:
            print("No config.yaml found, using defaults")

    def _deep_merge(self, base: dict, override: dict):
        """Deep merge override into base"""
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._deep_merge(base[key], value)
            else:
                base[key] = value

    def get(self, key: str, default: Any = None) -> Any:
        """Get config value using dot notation (e.g., 'server.port')"""
        keys = key.split('.')
        value = self._config
        for k in keys:
            if isinstance(value, dict) and k in value:
                value = value[k]
            else:
                return default
        return value

    def get_section(self, section: str) -> Dict[str, Any]:
        """Get entire config section"""
        return self._config.get(section, {})

    def reload(self):
        """Reload configuration from file"""
        self._load_config()

    @property
    def all(self) -> Dict[str, Any]:
        """Get all configuration"""
        return self._config.copy()


# Singleton instance
config = Config()
