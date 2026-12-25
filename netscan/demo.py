"""Clearly labelled synthetic observations; no network or API calls."""

def demo_results():
    return [
        {"host": "synthetic-host", "state": "open", "protocol": "tcp", "port": 22,
         "service": "ssh", "product_version": "Synthetic SSH", "source": "synthetic"},
        {"host": "synthetic-host", "state": "open", "protocol": "tcp", "port": 443,
         "service": "https", "product_version": "Synthetic HTTPS", "source": "synthetic"},
        {"host": "synthetic-host", "state": "open|filtered", "protocol": "udp", "port": 53,
         "service": "domain", "product_version": "", "source": "synthetic"},
    ]
