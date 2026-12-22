# AI-Powered Adaptive Threat Detection and Automated Recovery

A runnable academic prototype implementing the project described in the presentation.

## Features
- CSV ingestion for CICIDS2017 / NSL-KDD-style network-flow datasets
- Preprocessing and Random Forest known-attack classification
- Isolation Forest anomaly detection
- Combined risk score and severity levels
- SQLite event and response audit log
- Streamlit dashboard
- Analyst feedback and model retraining
- Safe response simulator (does not change firewall/network/host settings)

## Run
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Open the local URL shown by Streamlit.

## Dataset setup
Put a CSV file in `data/` or upload it in the dashboard. The CSV should contain numeric flow features and preferably a label column.
Common label column names supported: `Label`, `label`, `class`, `Class`, `Attack`, `attack`.

For CICIDS2017, combine/clean the CSV files first if needed. For NSL-KDD, use its CSV representation.
The app infers a binary label: benign/normal -> 0, anything else -> 1. If your labels use a different convention, edit `is_attack_label()` in `src/pipeline.py`.

## Safe response note
The response module is intentionally a simulator. It records actions such as "would isolate host" and "would block IP" without executing operating-system commands. Real enforcement should only be added in an authorized, isolated lab after review, allowlisting, rollback testing and approval controls.

## Project structure
- `app.py`: Streamlit UI
- `src/pipeline.py`: preprocessing, training, prediction and scoring
- `src/database.py`: SQLite persistence
- `src/response.py`: safe response simulation
- `src/demo.py`: demo traffic generator
## System Architecture

The proposed system uses machine learning techniques to detect known cyberattacks and identify abnormal network traffic.

### Workflow

1. Network traffic data is collected from CICIDS2017 and NSL-KDD datasets.
2. Data preprocessing removes invalid values and prepares numerical features.
3. Random Forest classifies known network attacks.
4. Isolation Forest detects unusual traffic patterns.
5. A combined risk score determines the threat severity.
6. Detected events are stored in an SQLite database.
7. The response simulator records recommended security actions.
8. Analyst feedback supports future model retraining.

## Machine Learning Algorithms

| Algorithm | Purpose |
|---|---|
| Random Forest | Supervised attack classification |
| Isolation Forest | Unsupervised anomaly detection |

## Technologies Used

- Python
- Scikit-learn
- Pandas
- NumPy
- Streamlit
- SQLite
- Joblib

## Future Enhancements

- Real-time network traffic monitoring.
- Improved model evaluation and performance metrics.
- Advanced threat visualization.
- Integration with authorized security monitoring tools.
- Enhanced automated incident response.

## Security Disclaimer

This project is an academic prototype. The response module simulates security actions and does not directly modify firewall, network, or operating-system settings.
