package com.material.xray.feature.routing

import androidx.annotation.StringRes
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.Saver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.material.xray.core.model.RoutingPolicyControl
import com.material.xray.core.model.RoutingRule
import com.material.xray.core.model.RoutingRuleOperator
import com.material.xray.core.model.XrayOutbound
import com.material.xray.core.model.normalizeRoutingNetwork
import com.material.xray.core.ui.R
import com.material.xray.core.ui.components.AppAlertDialog
import com.material.xray.core.ui.components.DropdownOption
import com.material.xray.core.ui.components.FadingOutlinedTextField as OutlinedTextField
import com.material.xray.core.ui.components.ReadOnlyDropdownField
import com.material.xray.core.ui.components.ScrolledTopAppBar
import com.material.xray.core.ui.components.SettingsFieldSpacing
import com.material.xray.core.ui.components.SettingsItemSpacing
import com.material.xray.core.ui.components.TooltipIconButton
import com.material.xray.core.ui.components.rememberPinnedTopAppBarScrollBehavior
import com.material.xray.core.ui.text.descriptionResource
import java.util.Locale
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.koin.compose.viewmodel.koinViewModel

private val routingRuleSaver: Saver<RoutingRule?, String> = Saver(
    save = { value -> value?.let { Json.encodeToString(it) } },
    restore = { saved -> runCatching { Json.decodeFromString<RoutingRule>(saved) }.getOrNull() },
)

private val protocolOptions = listOf("http", "tls", "quic", "bittorrent")

// Keep list inputs bounded inside the scrollable form so large pastes scroll internally instead of
// overflowing Compose's maximum layout height constraint.
private val ruleListLineLimits = TextFieldLineLimits.MultiLine(maxHeightInLines = 6)

private data class MatchModeOption(
    val value: RoutingRuleOperator,
    @param:StringRes val labelResource: Int,
    @param:StringRes val descriptionResource: Int,
)

private val matchModeOptions = listOf(
    MatchModeOption(
        value = RoutingRuleOperator.AND,
        labelResource = R.string.routing_match_all_label,
        descriptionResource = R.string.routing_match_all_description,
    ),
    MatchModeOption(
        value = RoutingRuleOperator.OR,
        labelResource = R.string.routing_match_any_label,
        descriptionResource = R.string.routing_match_any_description,
    ),
)

private data class NetworkOption(
    val value: String?,
    val wireValue: String,
    @param:StringRes val labelResource: Int?,
    val literalLabel: String?,
    @param:StringRes val descriptionResource: Int,
)

private val networkOptions = listOf(
    NetworkOption(
        value = null,
        wireValue = "",
        labelResource = R.string.routing_network_all_label,
        literalLabel = null,
        descriptionResource = R.string.routing_network_all_description,
    ),
    NetworkOption(
        value = "tcp",
        wireValue = "tcp",
        labelResource = null,
        literalLabel = "TCP",
        descriptionResource = R.string.routing_network_tcp_description,
    ),
    NetworkOption(
        value = "udp",
        wireValue = "udp",
        labelResource = null,
        literalLabel = "UDP",
        descriptionResource = R.string.routing_network_udp_description,
    ),
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RoutingRuleEditorScreen(
    editableRule: EditableRoutingRule,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
    viewModel: RoutingViewModel = koinViewModel(),
) {
    val rule = editableRule.rule
    val profileRouting by viewModel.profileRouting.collectAsStateWithLifecycle()
    val routingPolicyControl by viewModel.routingPolicyControl.collectAsStateWithLifecycle()
    val providerName by viewModel.automaticRoutingProviderName.collectAsStateWithLifecycle()
    var pendingProviderRule by rememberSaveable(rule.id, stateSaver = routingRuleSaver) {
        mutableStateOf<RoutingRule?>(null)
    }
    val profileRule = editableRule.profileOriginalRuleJson?.let { originalJson ->
        profileRouting?.rules?.firstOrNull {
            it.originalIndex == editableRule.profileOriginalIndex && it.originalRuleJson == originalJson
        }
    }
    val canSave = editableRule.profileOriginalRuleJson == null || profileRule != null
    val scrollBehavior = rememberPinnedTopAppBarScrollBehavior()
    val layoutDirection = LocalLayoutDirection.current

    fun saveRule(updatedRule: RoutingRule) {
        if (editableRule.subscriptionWide) {
            viewModel.updateSubscriptionRule(updatedRule)
        } else if (editableRule.profileOriginalRuleJson != null) {
            viewModel.updateProfileRule(profileRule ?: return, updatedRule)
        } else if (editableRule.isNew) {
            viewModel.addRule(updatedRule)
        } else {
            viewModel.updateRule(updatedRule)
        }
        onBack()
    }

    val name = rememberSaveable(rule.id, saver = TextFieldState.Saver) { TextFieldState(rule.name) }
    val domains = rememberSaveable(rule.id, saver = TextFieldState.Saver) { TextFieldState(rule.domains.joinToString(", ")) }
    val ips = rememberSaveable(rule.id, saver = TextFieldState.Saver) { TextFieldState(rule.ips.joinToString(", ")) }
    val port = rememberSaveable(rule.id, saver = TextFieldState.Saver) { TextFieldState(rule.port.orEmpty()) }
    var selectedOutbound by rememberSaveable(rule.id) { mutableStateOf(XrayOutbound.fromTag(rule.outboundTag).tag) }
    var selectedOperator by rememberSaveable(rule.id) { mutableStateOf(rule.operator) }
    var selectedNetwork by rememberSaveable(rule.id) { mutableStateOf(normalizeRoutingNetwork(rule.network).orEmpty()) }
    var selectedProtocols by rememberSaveable(rule.id) { mutableStateOf(rule.protocols.toSet()) }
    var showEmptyRuleDialog by rememberSaveable(rule.id) { mutableStateOf(false) }
    val availableProtocolOptions = remember(rule.protocols) { (protocolOptions + rule.protocols).distinct() }
    val outboundOption = remember(selectedOutbound) { XrayOutbound.fromTag(selectedOutbound) }
    val matchModeOption = remember(selectedOperator) { matchModeOptions.first { it.value == selectedOperator } }
    val networkOption = remember(selectedNetwork) {
        networkOptions.firstOrNull { it.wireValue == selectedNetwork } ?: networkOptions.first()
    }
    val outboundDescription = stringResource(outboundOption.descriptionResource)
    val matchModeLabel = stringResource(matchModeOption.labelResource)
    val matchModeDescription = stringResource(matchModeOption.descriptionResource)
    val networkLabel = networkOption.labelResource?.let { stringResource(it) } ?: networkOption.literalLabel.orEmpty()
    val networkDescription = stringResource(networkOption.descriptionResource)
    val outboundOptions = XrayOutbound.entries.map { option ->
        DropdownOption(
            value = option.tag,
            label = option.tag,
            description = stringResource(option.descriptionResource),
        )
    }
    val localizedMatchModeOptions = matchModeOptions.map { option ->
        DropdownOption(
            value = option.value.name,
            label = stringResource(option.labelResource),
            description = stringResource(option.descriptionResource),
        )
    }
    val localizedNetworkOptions = networkOptions.map { option ->
        DropdownOption(
            value = option.wireValue,
            label = option.labelResource?.let { stringResource(it) } ?: option.literalLabel.orEmpty(),
            description = stringResource(option.descriptionResource),
        )
    }

    fun editedRule(): RoutingRule = rule.copy(
        name = name.text.toString().trim().ifEmpty { rule.name },
        outboundTag = selectedOutbound,
        domains = splitRoutingEntries(domains.text.toString()),
        ips = splitRoutingEntries(ips.text.toString()),
        port = port.text.toString().trim().ifEmpty { null },
        network = normalizeRoutingNetwork(selectedNetwork),
        protocols = availableProtocolOptions.filter { it in selectedProtocols },
        operator = selectedOperator,
    )

    Scaffold(
        modifier = modifier.fillMaxSize().nestedScroll(scrollBehavior.nestedScrollConnection),
        contentWindowInsets = WindowInsets.navigationBars,
        topBar = {
            ScrolledTopAppBar(
                title = stringResource(if (editableRule.isNew) R.string.routing_add_rule_title else R.string.routing_edit_rule_title),
                scrollBehavior = scrollBehavior,
                showLogo = false,
                navigationIcon = {
                    TooltipIconButton(tooltip = stringResource(R.string.routing_rule_viewer_back), onClick = onBack) {
                        Icon(
                            Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.routing_rule_viewer_back),
                            modifier = Modifier.size(24.dp),
                        )
                    }
                },
                actions = {
                    TooltipIconButton(
                        tooltip = stringResource(R.string.routing_save),
                        enabled = canSave,
                        onClick = {
                            val edited = editedRule()
                            if (edited.matchesAllTraffic()) {
                                showEmptyRuleDialog = true
                            } else if (editableRule.providerSourced &&
                                routingPolicyControl == RoutingPolicyControl.SubscriptionProvider
                            ) {
                                pendingProviderRule = edited
                            } else {
                                saveRule(edited)
                            }
                        },
                    ) {
                        Icon(painterResource(R.drawable.save_24px), contentDescription = stringResource(R.string.routing_save), modifier = Modifier.size(24.dp))
                    }
                },
            )
        },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    start = padding.calculateStartPadding(layoutDirection),
                    top = padding.calculateTopPadding(),
                    end = padding.calculateEndPadding(layoutDirection),
                )
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 24.dp + padding.calculateBottomPadding()),
            verticalArrangement = Arrangement.spacedBy(SettingsFieldSpacing),
        ) {
            OutlinedTextField(
                state = name,
                label = { Text(stringResource(R.string.routing_name_label)) },
                lineLimits = TextFieldLineLimits.SingleLine,
                modifier = Modifier.fillMaxWidth(),
            )

            ReadOnlyDropdownField(
                label = stringResource(R.string.routing_outbound_tag_label),
                selectedText = outboundOption.tag,
                supportingText = outboundDescription,
                options = outboundOptions,
                onSelect = { selectedOutbound = it },
            )

            ReadOnlyDropdownField(
                label = stringResource(R.string.routing_match_mode_label),
                selectedText = matchModeLabel,
                supportingText = matchModeDescription,
                options = localizedMatchModeOptions,
                onSelect = { selectedOperator = RoutingRuleOperator.valueOf(it) },
            )

            OutlinedTextField(
                state = domains,
                label = { Text(stringResource(R.string.routing_domains_label)) },
                supportingText = { Text(stringResource(R.string.routing_domains_supporting_text)) },
                lineLimits = ruleListLineLimits,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                state = ips,
                label = { Text(stringResource(R.string.routing_ips_label)) },
                supportingText = { Text(stringResource(R.string.routing_ips_supporting_text)) },
                lineLimits = ruleListLineLimits,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                state = port,
                label = { Text(stringResource(R.string.routing_port_label)) },
                supportingText = { Text(stringResource(R.string.routing_port_supporting_text)) },
                lineLimits = TextFieldLineLimits.SingleLine,
                modifier = Modifier.fillMaxWidth(),
            )
            ReadOnlyDropdownField(
                label = stringResource(R.string.routing_network_label),
                selectedText = networkLabel,
                supportingText = networkDescription,
                options = localizedNetworkOptions,
                onSelect = { selectedNetwork = it },
            )

            ProtocolSelectionSection(
                availableProtocolOptions = availableProtocolOptions,
                selectedProtocols = selectedProtocols,
                onProtocolToggle = { protocol, enabled ->
                    selectedProtocols = if (enabled) {
                        selectedProtocols + protocol
                    } else {
                        selectedProtocols - protocol
                    }
                },
            )
            editableRule.rawJson?.let { rawJson ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 16.dp - SettingsFieldSpacing),
                ) {
                    HorizontalDivider()
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = stringResource(R.string.routing_rule_raw_json),
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Spacer(Modifier.height(SettingsFieldSpacing))
                    HighlightedJson(rawJson)
                }
            }
        }
    }

    if (showEmptyRuleDialog) {
        EmptyRuleDialog(onKeepEditing = { showEmptyRuleDialog = false })
    }

    if (pendingProviderRule != null) {
        AutomaticRuleRoutingDialog(
            providerName = providerName,
            onDismiss = { pendingProviderRule = null },
            onSwitchToManual = { pendingProviderRule?.let(::saveRule) },
        )
    }
}

@Composable
private fun ProtocolSelectionSection(
    availableProtocolOptions: List<String>,
    selectedProtocols: Set<String>,
    onProtocolToggle: (String, Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(top = 16.dp - SettingsFieldSpacing),
    ) {
        HorizontalDivider()
        Spacer(Modifier.height(12.dp))
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                text = stringResource(R.string.routing_protocols_label),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            Text(
                text = stringResource(R.string.routing_protocols_empty_description),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Spacer(Modifier.height(SettingsFieldSpacing))
        Column(verticalArrangement = Arrangement.spacedBy(SettingsItemSpacing)) {
            availableProtocolOptions.forEach { protocol ->
                val checked = protocol in selectedProtocols
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = MaterialTheme.shapes.small,
                    color = if (checked) {
                        MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.7f)
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerLow
                    },
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .toggleable(
                                value = checked,
                                onValueChange = { enabled -> onProtocolToggle(protocol, enabled) },
                            )
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = null,
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = protocol.uppercase(Locale.ROOT),
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EmptyRuleDialog(onKeepEditing: () -> Unit) {
    AppAlertDialog(
        onDismissRequest = onKeepEditing,
        icon = { Icon(Icons.Default.Warning, contentDescription = null) },
        title = { Text(stringResource(R.string.routing_catch_all_warning_title)) },
        text = { Text(stringResource(R.string.routing_catch_all_warning_description)) },
        confirmButton = {
            TextButton(onClick = onKeepEditing) {
                Text(stringResource(R.string.routing_catch_all_keep_editing))
            }
        },
    )
}

internal fun splitRoutingEntries(value: String): List<String> = buildList {
    for (line in value.lines()) {
        var start = 0
        var index = 0
        var escaped = false
        var inCharClass = false
        var charClassContentStart = -1
        var braceDepth = 0
        while (index < line.length) {
            val ch = line[index]
            when {
                escaped -> escaped = false

                ch == '\\' -> escaped = true

                inCharClass -> if (ch == ']' && index > charClassContentStart) {
                    inCharClass = false
                }

                ch == '[' && hasUnescapedCharClassClose(line, index + 1) -> {
                    inCharClass = true
                    charClassContentStart = if (index + 1 < line.length && line[index + 1] == '^') index + 2 else index + 1
                }

                ch == '{' && (braceDepth > 0 || hasUnescapedClose(line, index + 1, '}')) -> braceDepth++

                ch == '}' && braceDepth > 0 -> braceDepth--

                ch == ',' && braceDepth == 0 -> {
                    line.substring(start, index).trim().takeIf(String::isNotEmpty)?.let(::add)
                    start = index + 1
                }
            }
            index++
        }
        line.substring(start).trim().takeIf(String::isNotEmpty)?.let(::add)
    }
}

private fun hasUnescapedCharClassClose(line: String, fromIndex: Int): Boolean {
    val contentStart = if (fromIndex < line.length && line[fromIndex] == '^') fromIndex + 1 else fromIndex
    return hasUnescapedClose(line, contentStart + 1, ']')
}

private fun hasUnescapedClose(line: String, fromIndex: Int, closeChar: Char): Boolean {
    var escaped = false
    for (index in fromIndex until line.length) {
        val ch = line[index]
        when {
            escaped -> escaped = false
            ch == '\\' -> escaped = true
            ch == closeChar -> return true
        }
    }
    return false
}
