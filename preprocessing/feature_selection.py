import pandas as pd
from sklearn.feature_selection import SelectKBest, chi2


def select_kbest_features(X, y, k=500):
    X = pd.DataFrame(X)
    y = pd.Series(y)
    if k <= 0 or k > X.shape[1]:
        k = min(500, X.shape[1])
    selector = SelectKBest(score_func=chi2, k=k)
    X_selected = selector.fit_transform(X, y)
    selected_columns = X.columns[selector.get_support()]
    return pd.DataFrame(X_selected, columns=selected_columns)
