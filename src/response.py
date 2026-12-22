from src.database import save_response

def respond(event_id, severity, source_ip=None, host=None):
    """
    Safe academic prototype: logs intended response actions only.
    It does not alter firewall rules, terminate processes, isolate devices,
    or restore files.
    """
    actions = []
    if severity in {"Critical", "High"}:
        actions.append(("Quarantine host", f"Would isolate host: {host or 'unknown host'}"))
        actions.append(("Block source IP", f"Would block IP: {source_ip or 'unknown IP'}"))
        actions.append(("Restore clean state", "Would initiate approved backup restoration workflow"))
    elif severity == "Medium":
        actions.append(("Increase monitoring", "Would increase monitoring and request analyst review"))
    else:
        actions.append(("Record event", "Low-risk event recorded; no containment action"))
    for action, note in actions:
        save_response(event_id, action, "SIMULATED", note)
    return actions
