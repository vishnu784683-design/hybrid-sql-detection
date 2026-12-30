from training.trainer import calculate_classification_metrics


def test_calculate_classification_metrics():
    y_true = [1, 0, 1, 0]
    y_pred = [1, 0, 0, 0]
    metrics = calculate_classification_metrics(y_true, y_pred)
    assert "accuracy" in metrics
    assert "precision" in metrics
    assert "recall" in metrics
    assert "f1_score" in metrics
