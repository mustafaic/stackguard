"""Independent, stable pages for screens containing multiple result sets."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Page:
    total: int
    number: int
    key: str
    size: int = 100

    @classmethod
    def from_params(cls, params, key, total, *, size=100):
        try:
            requested = int(params.get(key, 1))
        except (ValueError, TypeError):
            requested = 1
        last = max(1, (total + size - 1) // size)
        return cls(total, min(last, max(1, requested)), key, size)

    @property
    def offset(self):
        return (self.number - 1) * self.size

    def apply(self, query):
        return query.offset(self.offset).limit(self.size)
