"""Example 4: Class member method combining __init__ state and method arguments."""


class ScoreService:
    def __init__(self, bonus: int = 0):
        self.bonus = bonus

    def calc_average(self, scores: list[int]) -> float:
        """Compute bonus-adjusted average score."""
        return (sum(scores) + self.bonus) / len(scores)
