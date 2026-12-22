import streamlit as st
import pandas as pd

from src.pipeline import (
    load_dataset,
    train_models,
    predict,
    models_ready
)

from src.database import (
    init_db,
    save_event,
    save_feedback,
    get_events,
    get_responses
)

from src.response import respond


# =====================================
# APP CONFIGURATION
# =====================================

st.set_page_config(
    page_title="AI Adaptive Threat Detection",
    page_icon="🛡️",
    layout="wide"
)

# Initialize database
init_db()

st.title("🛡️ AI-Powered Adaptive Threat Detection")
st.subheader("Automated Recovery and Intelligent Security Monitoring")

st.caption(
    "Random Forest | Isolation Forest | CICIDS2017 | NSL-KDD"
)


# =====================================
# SIDEBAR NAVIGATION
# =====================================

st.sidebar.title("Navigation")

page = st.sidebar.radio(
    "Select Module",
    [
        "Dashboard",
        "Train Models",
        "Detect Threats",
        "Analyst Feedback",
        "Audit Logs"
    ]
)

st.sidebar.info(
    "Automated response is running in safe simulation mode."
)


# =====================================
# DASHBOARD
# =====================================

if page == "Dashboard":

    st.header("Security Overview")

    events = get_events()
    responses = get_responses()

    total = len(events)

    critical = sum(
        1 for event in events
        if event[3] == "Critical"
    )

    high = sum(
        1 for event in events
        if event[3] == "High"
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Events", total)
    c2.metric("Critical Alerts", critical)
    c3.metric("High Alerts", high)
    c4.metric("Response Actions", len(responses))

    st.divider()

    st.subheader("System Architecture")

    st.write(
        """
        Network Traffic
        ↓
        Data Preprocessing
        ↓
        Random Forest + Isolation Forest
        ↓
        Risk Assessment
        ↓
        Threat Detection
        ↓
        Automated Response Simulation
        ↓
        SQLite Database
        """
    )

    st.subheader("Model Status")

    if models_ready():
        st.success("A trained model is available.")
    else:
        st.warning("Models are not trained yet.")

    if events:

        st.subheader("Recent Security Events")

        events_df = pd.DataFrame(
            events[:20],
            columns=[
                "ID",
                "Created At",
                "Prediction",
                "Severity",
                "Risk Score",
                "Analyst Label"
            ]
        )

        st.dataframe(
            events_df,
            width="stretch",
            hide_index=True
        )

    else:
        st.info("No security events recorded yet.")


# =====================================
# TRAIN MODELS
# =====================================

elif page == "Train Models":

    st.header("Machine Learning Model Training")

    st.write(
        "Upload one labelled dataset at a time."
    )

    dataset_type = st.selectbox(
        "Select Dataset",
        [
            "CICIDS2017",
            "NSL-KDD"
        ]
    )

    if dataset_type == "CICIDS2017":

        uploaded = st.file_uploader(
            "Upload CICIDS2017 CSV file",
            type=["csv"],
            key="cic_train"
        )

    else:

        uploaded = st.file_uploader(
            "Upload KDDTrain+ TXT file",
            type=["txt"],
            key="nsl_train"
        )

    if uploaded is not None:

        st.success(
            f"Selected file: {uploaded.name}"
        )

        if st.button(
            "Train Machine Learning Models",
            type="primary"
        ):

            try:

                with st.spinner(
                    "Loading and preprocessing dataset..."
                ):

                    uploaded.seek(0)
                    df = load_dataset(uploaded)

                st.write(
                    f"Dataset records: {len(df)}"
                )

                with st.spinner(
                    "Training Random Forest and Isolation Forest..."
                ):

                    metrics = train_models(df)

                st.success(
                    "Both models trained successfully!"
                )

                st.subheader("Model Evaluation Results")

                a, b, c, d = st.columns(4)

                a.metric(
                    "Accuracy",
                    f"{metrics['accuracy'] * 100:.2f}%"
                )

                b.metric(
                    "Precision",
                    f"{metrics['precision'] * 100:.2f}%"
                )

                c.metric(
                    "Recall",
                    f"{metrics['recall'] * 100:.2f}%"
                )

                d.metric(
                    "F1 Score",
                    f"{metrics['f1'] * 100:.2f}%"
                )

                st.json(metrics)

            except Exception as error:

                st.error(
                    f"Training error: {error}"
                )


# =====================================
# THREAT DETECTION
# =====================================

elif page == "Detect Threats":

    st.header("Cyber Threat Detection")

    if not models_ready():

        st.warning(
            "Train a model before performing detection."
        )

    else:

        uploaded = st.file_uploader(
            "Upload traffic file for detection",
            type=["csv", "txt"],
            key="detect_file"
        )

        if uploaded is not None:

            if st.button(
                "Analyze Network Traffic",
                type="primary"
            ):

                try:

                    with st.spinner(
                        "Analyzing network traffic..."
                    ):

                        uploaded.seek(0)
                        df = load_dataset(uploaded)

                        result = predict(df)

                        st.session_state["result"] = result

                    st.success(
                        "Traffic analysis completed!"
                    )

                except Exception as error:

                    st.error(
                        f"Detection error: {error}"
                    )

    if "result" in st.session_state:

        result = st.session_state["result"]

        st.subheader("Detection Results")

        st.dataframe(
            result,
            width="stretch",
            hide_index=True
        )

        suspicious = result[
            result["predicted_attack"] == "Suspicious"
        ]

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Total Records",
            len(result)
        )

        c2.metric(
            "Suspicious Records",
            len(suspicious)
        )

        c3.metric(
            "Normal Records",
            len(result) - len(suspicious)
        )

        st.subheader("Threat Severity")

        st.bar_chart(
            result["severity"].value_counts(),
            width="stretch"
        )

        if st.button(
            "Save Alerts and Simulate Response"
        ):

            try:

                count = 0

                for _, row in suspicious.iterrows():

                    event_id = save_event(
                        row.to_dict()
                    )

                    respond(
                        event_id,
                        row["severity"],
                        source_ip=row.get(
                            "Source IP",
                            row.get("Src IP", None)
                        ),
                        host=row.get("Host", None)
                    )

                    count += 1

                st.success(
                    f"{count} suspicious events saved. "
                    "Response actions simulated."
                )

            except Exception as error:

                st.error(
                    f"Error saving alerts: {error}"
                )

        st.download_button(
            "Download Detection Report",
            result.to_csv(
                index=False
            ).encode("utf-8"),
            "threat_detection_report.csv",
            "text/csv",
            width="stretch"
        )


# =====================================
# ANALYST FEEDBACK
# =====================================

elif page == "Analyst Feedback":

    st.header("Analyst Feedback")

    rows = get_events()

    if not rows:

        st.info(
            "No security events available."
        )

    else:

        df = pd.DataFrame(
            rows,
            columns=[
                "Event ID",
                "Created At",
                "Prediction",
                "Severity",
                "Risk Score",
                "Analyst Label"
            ]
        )

        st.dataframe(
            df,
            width="stretch",
            hide_index=True
        )

        event_id = st.number_input(
            "Enter Event ID",
            min_value=1,
            step=1
        )

        label = st.selectbox(
            "Correct Classification",
            ["Normal", "Attack"]
        )

        if st.button(
            "Save Analyst Feedback",
            type="primary"
        ):

            try:

                save_feedback(
                    int(event_id),
                    1 if label == "Attack" else 0
                )

                st.success(
                    "Analyst feedback saved successfully."
                )

            except Exception as error:

                st.error(
                    f"Feedback error: {error}"
                )


# =====================================
# AUDIT LOGS
# =====================================

elif page == "Audit Logs":

    st.header("Security Audit Logs")

    st.subheader("Threat Detection Events")

    events = get_events()

    if events:

        events_df = pd.DataFrame(
            events,
            columns=[
                "ID",
                "Created At",
                "Prediction",
                "Severity",
                "Risk Score",
                "Analyst Label"
            ]
        )

        st.dataframe(
            events_df,
            width="stretch",
            hide_index=True
        )

    else:

        st.info("No threat detection events available.")

    st.divider()

    st.subheader("Automated Response Logs")

    responses = get_responses()

    if responses:

        responses_df = pd.DataFrame(
            responses,
            columns=[
                "ID",
                "Created At",
                "Event ID",
                "Action",
                "Status",
                "Notes"
            ]
        )

        st.dataframe(
            responses_df,
            width="stretch",
            hide_index=True
        )

    else:

        st.info("No automated response logs available.")
