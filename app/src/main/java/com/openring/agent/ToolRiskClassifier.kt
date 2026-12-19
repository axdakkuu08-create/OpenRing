package com.openring.agent

/**
 * Default-deny risk classification: only explicitly read-only tools are exempt from confirmation.
 * New tools are high-risk until reviewed and added to the read-only allowlist.
 */
object ToolRiskClassifier {

    private val READ_ONLY_TOOLS = setOf(
        "get_installed_apps",
        "get_view_tree",
        "get_cached_scan",
        "summarize_view_tree",
        "list_scheduled_scripts",
        "memory_list_facts",
        "memory_get_session_summary",
        "memory_recall",
        "list_prompt_notes",
        "get_prompt_note",
    )

    fun isHighRisk(toolName: String): Boolean {
        val name = toolName.trim()
        if (name.isEmpty()) return true
        if (name.startsWith("skill_")) return true
        return name !in READ_ONLY_TOOLS
    }
}
