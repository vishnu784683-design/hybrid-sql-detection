import pandas as pd

from preprocessing.cleaner import normalize_sql_text, tokenize_sql_text
from preprocessing.feature_selection import select_kbest_features
from preprocessing.sequence_encoder import encode_sequence


def test_normalize_sql_text():
    text = "SELECT * FROM users WHERE name = 'admin' OR 1=1 -- comment"
    output = normalize_sql_text(text)
    assert "select" in output.lower()
    assert "or" in output.lower()
    assert "1=1" in output


def test_tokenize_sql_text():
    text = "SELECT * FROM users WHERE id = 1"
    tokens = tokenize_sql_text(text)
    assert isinstance(tokens, list)
    assert len(tokens) > 0


def test_select_kbest_features():
    X = pd.DataFrame({"token_1": [1, 0, 1, 0], "token_2": [0, 1, 0, 1]})
    y = pd.Series([0, 1, 0, 1])
    result = select_kbest_features(X, y, k=1)
    assert len(result.columns) == 1


def test_encode_sequence():
    seq = encode_sequence(["select", "from", "users"], vocab_size=100)
    assert isinstance(seq, list)
    assert len(seq) == 3
