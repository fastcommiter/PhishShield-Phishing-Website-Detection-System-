from pathlib import Path
import json
import pickle
import sqlite3

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import (
    GradientBoostingClassifier,
    RandomForestClassifier,
    ExtraTreesClassifier,
    VotingClassifier,
)
from sklearn import metrics


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR / "DataFiles" / "phishing.csv"
DB_PATH = BASE_DIR / "phishdetector.db"
MODEL_PATH = BASE_DIR / "newmodel.pkl"


print("Loading original dataset...")
data = pd.read_csv(DATASET_PATH)
data = data.drop(columns=["Index"], errors="ignore")

# Pull ONLY manually verified samples. Do not train on url_cache predictions.
if DB_PATH.exists():
    with sqlite3.connect(DB_PATH) as conn:
        verified_rows = conn.execute("""
            SELECT features_json, class_label
            FROM verified_training_data
        """).fetchall()

    if verified_rows:
        verified_features = [json.loads(row[0]) for row in verified_rows]
        verified_labels = [row[1] for row in verified_rows]

        verified_df = pd.DataFrame(
            verified_features,
            columns=[column for column in data.columns if column != "class"]
        )
        verified_df["class"] = verified_labels
        data = pd.concat([data, verified_df], ignore_index=True)
        print(f"Added {len(verified_rows)} manually verified samples.")

y = data["class"].astype(int)
X = data.drop(columns=["class"])

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print(f"Train: {X_train.shape} | Test: {X_test.shape}")

gbc_v = GradientBoostingClassifier(
    n_estimators=200, max_depth=4, learning_rate=0.1,
    subsample=0.8, max_features="sqrt", random_state=42
)
rf_v = RandomForestClassifier(
    n_estimators=200, max_features="sqrt",
    min_samples_leaf=2, random_state=42, n_jobs=-1
)
et_v = ExtraTreesClassifier(
    n_estimators=200, max_features="sqrt",
    min_samples_leaf=2, random_state=42, n_jobs=-1
)

best_model = VotingClassifier(
    estimators=[("gbc", gbc_v), ("rf", rf_v), ("et", et_v)],
    voting="soft"
)

print("Training...")
best_model.fit(X_train, y_train)

y_pred = best_model.predict(X_test)
accuracy = metrics.accuracy_score(y_test, y_pred)
print(f"Accuracy: {accuracy:.4f}")

with open(MODEL_PATH, "wb") as model_file:
    pickle.dump(best_model, model_file)

with open(MODEL_PATH, "rb") as model_file:
    loaded = pickle.load(model_file)

print(f"Verified reload accuracy: {metrics.accuracy_score(y_test, loaded.predict(X_test)):.4f}")
print(f"Model saved at: {MODEL_PATH}")
