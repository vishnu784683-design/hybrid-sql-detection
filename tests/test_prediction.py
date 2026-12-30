from prediction.predictor import score_input_query, compute_risk_score


def test_score_input_query():
    value = score_input_query("SELECT * FROM users WHERE id = 1")
    assert isinstance(value, float)
    assert 0.0 <= value <= 1.0


def test_compute_risk_score():
    score = compute_risk_score(0.98)
    assert isinstance(score, int)
    assert 0 <= score <= 100
