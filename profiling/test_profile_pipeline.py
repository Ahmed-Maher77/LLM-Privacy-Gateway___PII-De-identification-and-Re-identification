import unittest

from profile_pipeline import aggregate, percentile


class PercentileTests(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        values = [4.0, 1.0, 3.0, 2.0]
        self.assertEqual(percentile(values, 0.50), 2.0)
        self.assertEqual(percentile(values, 0.95), 4.0)

    def test_aggregate_reports_counts_and_statistics(self):
        result = aggregate({"detect.regex": [0.4, 0.1, 0.3, 0.2]})
        self.assertEqual(result["detect.regex"]["n"], 4)
        self.assertEqual(result["detect.regex"]["p50_seconds"], 0.2)
        self.assertEqual(result["detect.regex"]["p95_seconds"], 0.4)
        self.assertEqual(result["detect.regex"]["mean_seconds"], 0.25)

    def test_empty_input_and_invalid_quantile_rejected(self):
        with self.assertRaises(ValueError):
            percentile([], 0.5)
        with self.assertRaises(ValueError):
            percentile([1.0], 0.0)


if __name__ == "__main__":
    unittest.main()
