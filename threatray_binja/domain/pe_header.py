from dataclasses import dataclass

from threatray_binja.domain.address import Address


@dataclass(frozen=True)
class PeHeader:
    image_base: Address
