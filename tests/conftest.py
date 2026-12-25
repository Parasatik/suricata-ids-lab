"""Pytest configuration registering custom IDS test markers."""


def pytest_configure(config):
    """Register True Positive (tp) and False Positive (fp) markers."""
    config.addinivalue_line("markers", "tp: True Positive detection verification tests")
    config.addinivalue_line("markers", "fp: False Positive benign traffic verification tests")
