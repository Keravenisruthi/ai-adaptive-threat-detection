from pathlib import Path
import csv
import io

import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler


MODEL_DIR = Path("models")
MODEL_DIR.mkdir(parents=True, exist_ok=True)

RF_PATH = MODEL_DIR / "random_forest.joblib"
IF_PATH = MODEL_DIR / "isolation_forest.joblib"
FEATURES_PATH = MODEL_DIR / "features.joblib"

NSL_COLUMNS = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
    "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root",
    "num_file_creations", "num_shells", "num_access_files",
    "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate",
    "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate",
    "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate", "label", "difficulty",
]

LABEL_CANDIDATES = ["Label", "label", "class", "Class", "Attack", "attack", "target"]


def _read_uploaded_bytes(file_path):
    """Read paths and Streamlit UploadedFile objects safely, including repeated reads."""
    if hasattr(file_path, "getvalue"):
        return file_path.getvalue()
    if hasattr(file_path, "read"):
        if hasattr(file_path, "seek"):
            file_path.seek(0)
        raw = file_path.read()
        if hasattr(file_path, "seek"):
            file_path.seek(0)
        return raw
    return Path(file_path).read_bytes()


def load_dataset(file_path):
    name = getattr(file_path, "name", str(file_path))
    suffix = Path(name).suffix.lower()
    raw = _read_uploaded_bytes(file_path)

    # Decode common dataset encodings.
    text = None
    for encoding in ("utf-8-sig", "latin1"):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            pass
    if text is None:
        raise ValueError("Could not decode the uploaded dataset.")

    first_line = next((line for line in text.splitlines() if line.strip()), "")
    comma_count = first_line.count(",")
    tab_count = first_line.count("\t")

    is_nsl = suffix == ".txt" or "kddtrain" in name.lower() or "kddtest" in name.lower()

    if is_nsl:
        # NSL-KDD downloads can be comma-separated or tab-separated.
        delimiter = "\t" if tab_count > comma_count else ","
        df = pd.read_csv(io.StringIO(text), sep=delimiter, header=None, skipinitialspace=True)

        # Some files have a header row; detect it and reload with header.
        if df.shape[1] in (42, 43):
            first_value = str(df.iloc[0, 0]).strip().lower()
            if first_value in {"duration", "label"}:
                df = pd.read_csv(io.StringIO(text), sep=delimiter, header=0, skipinitialspace=True)

        if df.shape[1] == 43:
            df.columns = NSL_COLUMNS
        elif df.shape[1] == 42:
            df.columns = NSL_COLUMNS[:-1]
        else:
            raise ValueError(
                f"NSL-KDD file was read as {df.shape[1]} columns. "
                f"Detected delimiter: {'TAB' if delimiter == chr(9) else 'COMMA'}. "
                "The file should contain 42 or 43 columns. Please check that you selected KDDTrain+.txt."
            )

        df = df.drop(columns=["difficulty"], errors="ignore")

    elif suffix == ".csv":
        df = pd.read_csv(io.StringIO(text), low_memory=False)
    else:
        raise ValueError("Upload a CICIDS CSV or NSL-KDD TXT file.")

    df.columns = [str(c).strip().replace("\ufeff", "") for c in df.columns]
    return df


def find_label_column(df):
    for col in LABEL_CANDIDATES:
        if col in df.columns:
            return col
    return None


def is_attack_label(value):
    if pd.isna(value):
        return 0
    label = str(value).strip().lower()
    return 0 if label in {"benign", "normal", "normal.", "0", "0.0", "false"} else 1


def prepare_frame(df, training=False):
    data = df.copy()
    data.columns = [str(c).strip().replace("\ufeff", "") for c in data.columns]

    label_col = find_label_column(data)
    y = None
    if label_col is not None:
        y = data[label_col].map(is_attack_label).astype(int)
        data = data.drop(columns=[label_col])

    drop_cols = [
        c for c in data.columns
        if str(c).strip().lower() in {
            "flow id", "src ip", "source ip", "dst ip", "destination ip",
            "timestamp", "protocol_name", "host", "hostname", "difficulty",
        }
    ]
    data = data.drop(columns=drop_cols, errors="ignore")
    data = data.replace([np.inf, -np.inf], np.nan)

    categorical_cols = data.select_dtypes(include=["object", "category"]).columns.tolist()
    if categorical_cols:
        data = pd.get_dummies(data, columns=categorical_cols, dummy_na=False, dtype=float)

    data = data.apply(pd.to_numeric, errors="coerce")
    data = data.dropna(axis=1, how="all")

    if data.empty:
        raise ValueError("No usable numeric features found. Check the dataset columns and delimiter.")
    if training and y is None:
        raise ValueError("Training dataset must contain a label column.")
    if training and y.nunique() < 2:
        raise ValueError("Dataset must contain both normal and attack records.")

    return data, y


def train_models(df):
    X, y = prepare_frame(df, training=True)
    X = X.reset_index(drop=True)
    y = y.reset_index(drop=True)

    if y.value_counts().min() < 2:
        raise ValueError("At least two examples of each class are needed.")

    features = list(X.columns)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    rf = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("model", RandomForestClassifier(
            n_estimators=180, random_state=42, class_weight="balanced", n_jobs=-1
        )),
    ])
    rf.fit(X_train, y_train)
    predictions = rf.predict(X_test)

    normal_data = X_train[y_train == 0]
    anomaly_source = normal_data if len(normal_data) >= 10 else X_train
    iso = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler()),
        ("model", IsolationForest(
            n_estimators=150, contamination="auto", random_state=42, n_jobs=-1
        )),
    ])
    iso.fit(anomaly_source)

    joblib.dump(rf, RF_PATH)
    joblib.dump(iso, IF_PATH)
    joblib.dump(features, FEATURES_PATH)

    return {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1": float(f1_score(y_test, predictions, zero_division=0)),
        "rows": int(len(df)),
        "features": int(len(features)),
    }


def models_ready():
    return RF_PATH.exists() and IF_PATH.exists() and FEATURES_PATH.exists()


def predict(df):
    if not models_ready():
        raise FileNotFoundError("Models are not trained. Train models first.")

    rf = joblib.load(RF_PATH)
    iso = joblib.load(IF_PATH)
    features = joblib.load(FEATURES_PATH)

    X, _ = prepare_frame(df, training=False)
    X = X.reindex(columns=features, fill_value=0)

    known_prob = rf.predict_proba(X)[:, 1]
    anomaly_raw = iso.decision_function(X)
    anomaly_flag = (iso.predict(X) == -1).astype(int)

    anomaly_strength = 1.0 / (
        1.0 + np.exp(np.clip(anomaly_raw * 5.0, -30, 30))
    )
    risk = np.clip(0.70 * known_prob + 0.30 * anomaly_strength, 0, 1)

    severity = np.where(
        risk >= 0.80, "Critical",
        np.where(risk >= 0.60, "High",
                 np.where(risk >= 0.35, "Medium", "Low"))
    )

    output = df.copy().reset_index(drop=True)
    output["known_attack_probability"] = known_prob
    output["anomaly_detected"] = anomaly_flag
    output["anomaly_score"] = anomaly_strength
    output["risk_score"] = risk
    output["severity"] = severity
    output["predicted_attack"] = np.where(
        (known_prob >= 0.5) | (anomaly_flag == 1), "Suspicious", "Normal"
    )
    return output

