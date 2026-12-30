from sklearn.feature_extraction.text import TfidfVectorizer


def build_tfidf_vectorizer(texts, max_features=5000, ngram_range=(1, 2), min_df=1, max_df=1.0):
    vectorizer = TfidfVectorizer(
        lowercase=True,
        ngram_range=ngram_range,
        min_df=min_df,
        max_df=max_df,
        max_features=max_features,
        strip_accents="unicode",
        token_pattern=r"(?u)\b\w\w+\b|[=<>;()'\"-]+"
    )
    vectorizer.fit(texts)
    return vectorizer
