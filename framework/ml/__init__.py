"""The advisory ML triage model.

    download  fetch the labelled dataset        -> data/train.csv
    features  TF-IDF over character n-grams
    train     split, fit, compare, save          -> models/triage.joblib
    evaluate  metrics and the report             -> out/ml_report.xlsx
    predict   score one finding's code (0..1); None when there is no model
"""
