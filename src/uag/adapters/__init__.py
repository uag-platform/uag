"""Industry adapter package separating universal governance from sector rules."""

from uag.adapters.banking_dora import BankingDoraAdapter
from uag.adapters.base import IndustryAdapter
from uag.adapters.cedar import CedarIndustryAdapter
from uag.adapters.cloud_nis2 import CloudNis2Adapter
from uag.adapters.opa import OpaIndustryAdapter

__all__ = [
    "BankingDoraAdapter",
    "CedarIndustryAdapter",
    "CloudNis2Adapter",
    "IndustryAdapter",
    "OpaIndustryAdapter",
]
