from dataclasses import dataclass
from typing import Tuple

from threatray_binja.domain.address import Address
from threatray_binja.domain.address_offset import AddressOffset
from threatray_binja.domain.function_match import FunctionMatch


@dataclass(frozen=True)
class InputAddressWithMatchingAddresses:
    address: Address
    address_offset: AddressOffset
    matches: Tuple[FunctionMatch, ...]
