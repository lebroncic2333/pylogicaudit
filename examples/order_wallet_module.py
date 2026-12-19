"""Example 6: Multi-function module for whole-file batch health audit."""


def format_currency(amount: int) -> str:
    """Format integer cents into USD display string."""
    return f"${amount}"


def average_order_value(orders: list[int]) -> float:
    """Return mean value across orders."""
    return sum(orders) / len(orders)


class TeamWallet:
    def __init__(self, bonus: int = 0):
        self.bonus = bonus

    def split_payout(self, members: list[int]) -> float:
        return (sum(members) + self.bonus) / len(members)
