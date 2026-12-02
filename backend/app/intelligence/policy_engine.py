PERMITTED_ACTIONS = {"analyze_url", "sync_events", "create_notification"}
ENABLED_ACTIONS = {"block_domain", "notify_high_risk"}
CONFIRMATION_ACTIONS = {"delete_history", "disable_monitoring", "export_data"}
PROHIBITED_ACTIONS = {"execute_shell", "execute_browser_script", "database_modification", "financial_action"}


def evaluate_action(action_type: str, target: str, global_enabled: bool, rule_enabled: bool = False) -> dict:
    if action_type in PROHIBITED_ACTIONS:
        return {"allowed": False, "classification": "prohibited", "reason": "Action is prohibited by policy."}
    if action_type in PERMITTED_ACTIONS:
        return {"allowed": True, "classification": "automatically_permitted", "reason": "Safe automatic action."}
    if action_type in ENABLED_ACTIONS:
        if global_enabled and rule_enabled:
            return {"allowed": True, "classification": "enabled_only", "reason": "Explicit automation settings are enabled."}
        return {"allowed": False, "classification": "requires_explicit_enablement", "reason": "Enable this action and global autonomy first."}
    if action_type in CONFIRMATION_ACTIONS:
        return {"allowed": False, "classification": "requires_confirmation", "reason": "User confirmation is required."}
    return {"allowed": False, "classification": "unknown_action", "reason": "Unknown actions are denied."}
