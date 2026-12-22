"""Features: TF-IDF over character n-grams of one line of code.

Character n-grams (2 to 5 characters, across word boundaries) rather than
whole words, because what separates a dangerous line from a safe one is often
punctuation:

    con.execute(f"... WHERE name = '{name}'")     <- f" ... '{ ... }'
    con.execute("... WHERE name = ?", (name,))     <- = ?", (

TF-IDF then weights each n-gram up when it is frequent in this line and down
when it occurs in nearly every line (like "self." or "return").
"""
from __future__ import annotations

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

NGRAM_RANGE = (2, 5)     # character n-gram lengths
MIN_DF = 3               # ignore n-grams seen in fewer than 3 statements
MAX_FEATURES = 200_000   # keep the most frequent n-grams only


def make_vectoriser(max_features: int = MAX_FEATURES) -> TfidfVectorizer:
    """A fresh (unfitted) TF-IDF vectoriser over character n-grams."""
    return TfidfVectorizer(
        analyzer="char",         # n-grams of characters, spaces included
        ngram_range=NGRAM_RANGE,
        min_df=MIN_DF,
        max_features=max_features,
        lowercase=False,         # SELECT and select may matter; keep case
        sublinear_tf=True,       # 1 + log(count): a repeated n-gram counts less
        dtype=np.float32,        # half the memory of float64, same ranking
    )
