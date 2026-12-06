"""Data collectors. Each one reads one source and never changes the system."""
from .journal import JournalCollector

__all__ = ["JournalCollector"]
