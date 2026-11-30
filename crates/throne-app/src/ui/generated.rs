// Generated once from the former Slint UI's declarations (tools/slint2rust.py, since removed); maintained by hand.
// The state the egui views draw from, with the API the controller calls.
#![allow(
    dead_code,
    unused_imports,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::new_without_default,
    clippy::clone_on_copy,
    clippy::derivable_impls,
    clippy::unused_unit
)]

use super::core::*;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AboutView {
    pub version: SharedString,
    pub sing_box: SharedString,
    pub xray: SharedString,
    pub toolkit: SharedString,
    pub go: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AsCell {
    pub text: SharedString,
    pub tip: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AsColumn {
    pub title: SharedString,
    pub column: i32,
    pub width: f32,
    pub stretch: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AsRow {
    pub cells: ModelRc<AsCell>,
    pub selected: bool,
    pub pinned: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AsView {
    pub headline: SharedString,
    pub detail: SharedString,
    pub footer: SharedString,
    pub columns: ModelRc<AsColumn>,
    pub rows: ModelRc<AsRow>,
    pub sort_column: i32,
    pub sort_ascending: bool,
    pub running: bool,
    pub has_pin: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BackupParts {
    pub profiles: bool,
    pub routes: bool,
    pub settings: bool,
    pub otp: bool,
    pub ip_lists: bool,
    pub icons: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChainHopRow {
    pub kind: SharedString,
    pub name: SharedString,
    pub address: SharedString,
    pub traffic: SharedString,
    pub result: SharedString,
    pub result_tip: SharedString,
    pub result_role: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChainView {
    pub title: SharedString,
    pub name: SharedString,
    pub rows: ModelRc<ChainHopRow>,
    pub error: SharedString,
    pub warning: SharedString,
    pub status: SharedString,
    pub status_role: SharedString,
    pub testing: bool,
    pub save_error: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChartCardLine {
    pub label: SharedString,
    pub kind: SharedString,
    pub color: Color,
    pub dot: bool,
    pub focus: bool,
    pub values: ModelRc<SharedString>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChartDot {
    pub x: f32,
    pub y: f32,
    pub color: Color,
    pub focus: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChartHover {
    pub active: bool,
    pub x: f32,
    pub has_y: bool,
    pub y: f32,
    pub value: SharedString,
    pub head: SharedString,
    pub sub: SharedString,
    pub arrows: ModelRc<SharedString>,
    pub lines: ModelRc<ChartCardLine>,
    pub dots: ModelRc<ChartDot>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChartLine {
    pub stroke: SharedString,
    pub fill: SharedString,
    pub color: Color,
    pub dashed: bool,
    pub has_end: bool,
    pub end_x: f32,
    pub end_y: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChoiceButton {
    pub text: SharedString,
    pub action: SharedString,
    pub primary: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CompletionRow {
    pub text: SharedString,
    pub shown: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnHeaderMenu {
    pub show: bool,
    pub sort_keys: ModelRc<SharedString>,
    pub sort_checked: ModelRc<bool>,
    pub widths: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnMenu {
    pub kind: i32,
    pub matched: SharedString,
    pub route_header: SharedString,
    pub route_enabled: bool,
    pub copy_dest: SharedString,
    pub copy_process: SharedString,
    pub close: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnPaneState {
    pub titles: ModelRc<SharedString>,
    pub header_tips: ModelRc<SharedString>,
    pub longest: ModelRc<SharedString>,
    pub sort_column: i32,
    pub sort_descending: bool,
    pub source_shown: bool,
    pub filters_shown: bool,
    pub filter_texts: ModelRc<SharedString>,
    pub expanded: bool,
    pub menu: ConnMenu,
    pub header_menu: ConnHeaderMenu,
    pub tip: SharedString,
    pub focus_serial: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnRow {
    pub cells: ModelRc<SharedString>,
    pub process: bool,
    pub expanded: bool,
    pub icon: Image,
    pub has_icon: bool,
    pub tip: SharedString,
    pub outbound_tip: SharedString,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConnRulesState {
    pub title: SharedString,
    pub hint: SharedString,
    pub server_mode: bool,
    pub servers: ModelRc<SharedString>,
    pub server_tips: ModelRc<SharedString>,
    pub server_index: i32,
    pub boxes: ModelRc<RuleBox>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DataLine {
    pub spans: ModelRc<DataSpan>,
    pub dim: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DataSpan {
    pub text: SharedString,
    pub tone: i32,
    pub action: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EndpointDetailRow {
    pub kind: SharedString,
    pub label: SharedString,
    pub value: SharedString,
    pub tone: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct EndpointRow {
    pub tag: SharedString,
    pub name: SharedString,
    pub state: SharedString,
    pub tone: SharedString,
    pub hint: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphLegendRow {
    pub key: SharedString,
    pub label: SharedString,
    pub kind: SharedString,
    pub color: Color,
    pub minor: bool,
    pub on: bool,
    pub values: ModelRc<SharedString>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GraphLine {
    pub y: f32,
    pub text: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GroupAdvancedForm {
    pub user_agent: SharedString,
    pub tls_version: i32,
    pub http_version: i32,
    pub send_hwid: i32,
    pub hwid: SharedString,
    pub hwid_os: SharedString,
    pub hwid_os_version: SharedString,
    pub hwid_model: SharedString,
    pub update_interval: SharedString,
    pub server_interval: i32,
    pub keep_working: bool,
    pub remove_duplicates: bool,
    pub remove_insecure: bool,
    pub remove_invalid: bool,
    pub url_test: bool,
    pub remove_unavailable: bool,
    pub sort_by_latency: bool,
    pub name_filter: SharedString,
    pub name_exclude: SharedString,
    pub country_filter: SharedString,
    pub endpoint_mode: i32,
    pub endpoint_address: SharedString,
    pub endpoint_list: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GroupAdvancedType {
    pub label: SharedString,
    pub checked: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GroupAdvancedView {
    pub subscription: bool,
    pub ua_placeholder: SharedString,
    pub tls_items: ModelRc<SharedString>,
    pub http_items: ModelRc<SharedString>,
    pub hwid_items: ModelRc<SharedString>,
    pub server_items: ModelRc<SharedString>,
    pub interval_placeholder: SharedString,
    pub hwid_placeholders: ModelRc<SharedString>,
    pub hwid_enabled: bool,
    pub country_hint: SharedString,
    pub errors: ModelRc<SharedString>,
    pub endpoint_modes: ModelRc<SharedString>,
    pub endpoint_lists: ModelRc<SharedString>,
    pub endpoint_hint: SharedString,
    pub endpoint_error: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GroupDialogData {
    pub editing: bool,
    pub show_share: bool,
    pub name: SharedString,
    pub r#type: i32,
    pub url: SharedString,
    pub url_error: SharedString,
    pub front: SharedString,
    pub front_error: SharedString,
    pub landing: SharedString,
    pub landing_error: SharedString,
    pub routes: ModelRc<SharedString>,
    pub route: i32,
    pub auto_clear: bool,
    pub skip_update: bool,
    pub import_route: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct GroupItem {
    pub name: SharedString,
    pub subscription: bool,
    pub tip: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HeaderMenuData {
    pub key_label: SharedString,
    pub keys: ModelRc<SharedString>,
    pub keys_checked: ModelRc<bool>,
    pub test_label: SharedString,
    pub test_enabled: bool,
    pub clear_enabled: bool,
    pub restore: bool,
    pub columns: ModelRc<SharedString>,
    pub columns_checked: ModelRc<bool>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct IpEditView {
    pub title: SharedString,
    pub name_placeholder: SharedString,
    pub url_error: SharedString,
    pub interval_placeholder: SharedString,
    pub interval_error: SharedString,
    pub managed_note: SharedString,
    pub entries_read_only: bool,
    pub summary: SharedString,
    pub summary_error: bool,
    pub editable: bool,
    pub inputs_enabled: bool,
    pub fetch_text: SharedString,
    pub fetch_enabled: bool,
    pub ok_enabled: bool,
    pub close_only: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct IpListRow {
    pub id: i32,
    pub name: SharedString,
    pub subtitle: SharedString,
    pub error: SharedString,
    pub tooltip: SharedString,
    pub refreshing: bool,
    pub can_refresh: bool,
    pub user: bool,
    pub top: f32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonCompletionItem {
    pub label: SharedString,
    pub detail: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonOutlineRow {
    pub depth: i32,
    pub label: SharedString,
    pub detail: SharedString,
    pub problem: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonPaneView {
    pub enabled: bool,
    pub read_only: bool,
    pub placeholder: SharedString,
    pub lines: SharedString,
    pub error_marks: SharedString,
    pub warning_marks: SharedString,
    pub digits: i32,
    pub problems: ModelRc<JsonProblem>,
    pub status: SharedString,
    pub status_tone: i32,
    pub outline: ModelRc<JsonOutlineRow>,
    pub outline_note: SharedString,
    pub can_complete: bool,
    pub completion_open: bool,
    pub completion: ModelRc<JsonCompletionItem>,
    pub completion_note: SharedString,
    pub completion_serial: i32,
    pub jump_start: i32,
    pub jump_end: i32,
    pub jump_serial: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct JsonProblem {
    pub text: SharedString,
    pub error: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogPaneState {
    pub filter_shown: bool,
    pub chips: ModelRc<SharedString>,
    pub chips_on: ModelRc<bool>,
    pub match_text: SharedString,
    pub search_error: SharedString,
    pub follow: bool,
    pub jump_text: SharedString,
    pub colors: ModelRc<Color>,
    pub selected_count: i32,
    pub scroll_serial: i32,
    pub focus_serial: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogRow {
    pub spans: ModelRc<LogSpan>,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LogSpan {
    pub text: SharedString,
    pub color: i32,
    pub bold: bool,
    pub hit: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ManagedGroup {
    pub id: i32,
    pub name: SharedString,
    pub r#type: SharedString,
    pub url: SharedString,
    pub info: SharedString,
    pub subscription: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MoveTarget {
    pub id: i32,
    pub name: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct NoteLine {
    pub kind: SharedString,
    pub text: SharedString,
    pub level: i32,
    pub marker: SharedString,
    pub bold: bool,
    pub url: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OtpForm {
    pub name: SharedString,
    pub secret: SharedString,
    pub issuer: SharedString,
    pub r#type: i32,
    pub algorithm: i32,
    pub digits: SharedString,
    pub period: SharedString,
    pub counter: SharedString,
    pub preview: SharedString,
    pub error: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct OtpRow {
    pub id: i32,
    pub name: SharedString,
    pub code: SharedString,
    pub timer: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PaletteRow {
    pub header: bool,
    pub before: SharedString,
    pub matched: SharedString,
    pub after: SharedString,
    pub path: SharedString,
    pub blocked: SharedString,
    pub disabled: bool,
    pub state: i32,
    pub keys: ModelRc<SharedString>,
    pub tip: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickerItem {
    pub text: SharedString,
    pub enabled: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickerRow {
    pub name: SharedString,
    pub status: SharedString,
    pub path: SharedString,
    pub tip: SharedString,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileFormRow {
    pub index: i32,
    pub kind: i32,
    pub label: SharedString,
    pub text: SharedString,
    pub checked: bool,
    pub options: ModelRc<SharedString>,
    pub current: i32,
    pub visible: bool,
    pub enabled: bool,
    pub error: SharedString,
    pub warning: SharedString,
    pub tip: SharedString,
    pub json: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileFormSection {
    pub title: SharedString,
    pub visible: bool,
    pub rows: ModelRc<ProfileFormRow>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfileRow {
    pub cells: ModelRc<SharedString>,
    pub services: ModelRc<ServiceIconData>,
    pub services_tip: SharedString,
    pub selected: bool,
    pub pinned: bool,
    pub ends_pinned: bool,
    pub latency_tone: i32,
    pub speed_down: SharedString,
    pub speed_down_na: bool,
    pub speed_up: SharedString,
    pub speed_up_na: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProfilesTableState {
    pub sort_column: i32,
    pub sort_descending: bool,
    pub latency_column: i32,
    pub speed_column: i32,
    pub reorder: bool,
    pub selected_count: i32,
    pub header_menu: HeaderMenuData,
    pub filter_fields: ModelRc<bool>,
    pub menu_serial: i32,
    pub menu_kind: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReChip {
    pub index: i32,
    pub editing: bool,
    pub text: SharedString,
    pub role: SharedString,
    pub tip: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReChipLine {
    pub chips: ModelRc<ReChip>,
    pub last: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReDns {
    pub custom: bool,
    pub remote: SharedString,
    pub remote_v6: bool,
    pub direct: SharedString,
    pub direct_v6: bool,
    pub final_index: i32,
    pub routing: bool,
    pub fakeip: bool,
    pub fakeip_v6: bool,
    pub remote_error: SharedString,
    pub direct_error: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReEndpointPane {
    pub title: SharedString,
    pub subtitle: SharedString,
    pub text: SharedString,
    pub pill: SharedString,
    pub tone: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReEndpointRow {
    pub id: i32,
    pub name: SharedString,
    pub missing: bool,
    pub subtitle: SharedString,
    pub offers_inner: bool,
    pub inner: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReEntry {
    pub label: SharedString,
    pub value: SharedString,
    pub issue: SharedString,
    pub error: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReHeader {
    pub name: SharedString,
    pub url: SharedString,
    pub auto_update: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReIssue {
    pub text: SharedString,
    pub role: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReLeaf {
    pub kind: i32,
    pub attr: SharedString,
    pub label: SharedString,
    pub tip: SharedString,
    pub indent: bool,
    pub input: i32,
    pub rows: ModelRc<ReChipLine>,
    pub menu: ModelRc<ReMenuItem>,
    pub editing: bool,
    pub edit_at: i32,
    pub edit_text: SharedString,
    pub edit_serial: i32,
    pub edit_invalid: bool,
    pub wide: bool,
    pub issues: SharedString,
    pub issues_role: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReMenuItem {
    pub title: SharedString,
    pub value: SharedString,
    pub enabled: bool,
    pub checked: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RePickerRow {
    pub kind: i32,
    pub label: SharedString,
    pub current: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReQuickPane {
    pub title: SharedString,
    pub pill: SharedString,
    pub tone: SharedString,
    pub intro: SharedString,
    pub off: bool,
    pub rows_note: SharedString,
    pub entries: ModelRc<ReEntry>,
    pub selected: i32,
    pub add_error: SharedString,
    pub add_rest: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReRow {
    pub number: SharedString,
    pub title: SharedString,
    pub suffix: SharedString,
    pub summary: SharedString,
    pub pill: SharedString,
    pub tone: SharedString,
    pub error: bool,
    pub issue: SharedString,
    pub dimmed: bool,
    pub endpoint: bool,
    pub checkable: bool,
    pub checked: bool,
    pub muted_title: bool,
    pub italic: bool,
    pub row: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReRulePane {
    pub name: SharedString,
    pub invert: bool,
    pub then_label: SharedString,
    pub then_tone: SharedString,
    pub then_tip: SharedString,
    pub then_issues: ReIssue,
    pub leaves: ModelRc<ReLeaf>,
    pub add_menu: ModelRc<ReMenuItem>,
    pub show_extras: bool,
    pub show_reject: bool,
    pub method_options: ModelRc<SharedString>,
    pub method_index: i32,
    pub no_drop: bool,
    pub reject_issues: ReIssue,
    pub show_sniff: bool,
    pub sniff_override: bool,
    pub sniff_issues: ReIssue,
    pub show_resolve: bool,
    pub strategy_options: ModelRc<SharedString>,
    pub strategy_index: i32,
    pub resolve_issues: ReIssue,
    pub show_options_toggle: bool,
    pub options_open: bool,
    pub override_address: SharedString,
    pub address_issues: ReIssue,
    pub override_port: SharedString,
    pub port_issues: ReIssue,
    pub fragment_options: ModelRc<SharedString>,
    pub fragment_index: i32,
    pub show_delay: bool,
    pub delay: SharedString,
    pub fragment_issues: ReIssue,
    pub spoof: SharedString,
    pub spoof_methods: ModelRc<SharedString>,
    pub spoof_method_index: i32,
    pub spoof_issues: ReIssue,
    pub json_open: bool,
    pub json: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteEditorView {
    pub title: SharedString,
    pub tab: i32,
    pub endpoints_tab: bool,
    pub remote: bool,
    pub header: ModelRc<ReHeader>,
    pub name_error: SharedString,
    pub url_error: SharedString,
    pub fetching: i32,
    pub default_index: i32,
    pub rows: ModelRc<ReRow>,
    pub selected: i32,
    pub final_pill: SharedString,
    pub final_tone: SharedString,
    pub filter: SharedString,
    pub filtering: bool,
    pub drop_gap: i32,
    pub can_duplicate: bool,
    pub can_delete: bool,
    pub delete_tip: SharedString,
    pub menu_duplicate: bool,
    pub menu_top: bool,
    pub menu_bottom: bool,
    pub menu_toggle: SharedString,
    pub menu_remove: SharedString,
    pub menu_remove_enabled: bool,
    pub pane: i32,
    pub rule: ModelRc<ReRulePane>,
    pub quick: ModelRc<ReQuickPane>,
    pub endpoint: ModelRc<ReEndpointPane>,
    pub picker_open: bool,
    pub picker: ModelRc<RePickerRow>,
    pub picker_current: i32,
    pub endpoint_candidates: ModelRc<SharedString>,
    pub endpoint_rows: ModelRc<ReEndpointRow>,
    pub dns: ModelRc<ReDns>,
    pub dns_object_note: bool,
    pub status: SharedString,
    pub status_role: SharedString,
    pub ask_title: SharedString,
    pub ask_text: SharedString,
    pub ask_yes: SharedString,
    pub ask_no: SharedString,
    pub note_title: SharedString,
    pub note_text: SharedString,
    pub preview_title: SharedString,
    pub preview_warnings: SharedString,
    pub preview_text: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RouteRow {
    pub id: i32,
    pub name: SharedString,
    pub kind: SharedString,
    pub active: bool,
    pub owner: SharedString,
    pub tip: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuleBox {
    pub label: SharedString,
    pub tip: SharedString,
    pub checked: bool,
    pub separator: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanResultRow {
    pub address: SharedString,
    pub port: SharedString,
    pub loss: SharedString,
    pub latency: SharedString,
    pub selected: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ScanView {
    pub title: SharedString,
    pub concurrency_placeholder: SharedString,
    pub stop_after_error: SharedString,
    pub concurrency_error: SharedString,
    pub settings_enabled: bool,
    pub results_summary: SharedString,
    pub sort_column: i32,
    pub sort_ascending: bool,
    pub has_results: bool,
    pub remove_enabled: bool,
    pub result_count: i32,
    pub progress: f32,
    pub status: SharedString,
    pub status_error: bool,
    pub log0: SharedString,
    pub log1: SharedString,
    pub log2: SharedString,
    pub start_enabled: bool,
    pub pause_text: SharedString,
    pub pause_enabled: bool,
    pub copied: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServiceCheckChoice {
    pub icon: ServiceIconData,
    pub name: SharedString,
    pub checked: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServiceCheckLine {
    pub label: SharedString,
    pub choices: ModelRc<ServiceCheckChoice>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ServiceIconData {
    pub id: SharedString,
    pub initials: SharedString,
    pub tile: Color,
    pub state: i32,
    pub tip: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SettingRow {
    pub kind: i32,
    pub label: SharedString,
    pub text: SharedString,
    pub checked: bool,
    pub options: ModelRc<SharedString>,
    pub index: i32,
    pub error: SharedString,
    pub warning: SharedString,
    pub tip: SharedString,
    pub placeholder: SharedString,
    pub services: ModelRc<ServiceCheckLine>,
    pub hints: ModelRc<SharedString>,
    pub enabled: bool,
    pub items: ModelRc<SharedString>,
    pub note: SharedString,
    pub presets: ModelRc<SharedString>,
    pub recent: ModelRc<SharedString>,
    pub status_role: i32,
    pub buttons: ModelRc<SharedString>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Spark {
    pub lines: ModelRc<ChartLine>,
    pub ceiling: SharedString,
    pub caption: SharedString,
    pub hover: ChartHover,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StatRow {
    pub section: bool,
    pub label: SharedString,
    pub value: SharedString,
    pub services: bool,
    pub charts: bool,
    pub endpoints: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct StatServices {
    pub icons: ModelRc<ServiceIconData>,
    pub kind: SharedString,
    pub listed: SharedString,
    pub error: SharedString,
    pub checked: SharedString,
    pub can_check: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SubCard {
    pub visible: bool,
    pub title: SharedString,
    pub has_quota: bool,
    pub quota_progress: f32,
    pub quota_danger: bool,
    pub quota_text: SharedString,
    pub expiry_text: SharedString,
    pub expiry_urgent: bool,
    pub expiry_tip: SharedString,
    pub interval_text: SharedString,
    pub interval_tip: SharedString,
    pub has_portal: bool,
    pub has_support: bool,
    pub announce_unseen: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SubDetailRow {
    pub label: SharedString,
    pub text: SharedString,
    pub danger: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ThemeColors {
    pub custom: bool,
    pub dark: bool,
    pub background: Color,
    pub foreground: Color,
    pub alternate_background: Color,
    pub control_background: Color,
    pub control_foreground: Color,
    pub accent_background: Color,
    pub accent_foreground: Color,
    pub selection_background: Color,
    pub selection_foreground: Color,
    pub border: Color,
    pub base: Color,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TrafficBar {
    pub down: f32,
    pub up: f32,
    pub label: SharedString,
    pub tip: SharedString,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TrayPickerView {
    pub title: SharedString,
    pub back: bool,
    pub stop: SharedString,
    pub page: SharedString,
    pub prev: bool,
    pub next: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VpnAuthField {
    pub label: SharedString,
    pub kind: SharedString,
    pub value: SharedString,
    pub options: ModelRc<SharedString>,
    pub option: i32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct VpnAuthView {
    pub title: SharedString,
    pub endpoint: SharedString,
    pub error: SharedString,
    pub banner: SharedString,
    pub message: SharedString,
    pub url: SharedString,
    pub deadline: SharedString,
    pub status: SharedString,
    pub submit: SharedString,
    pub cancel: SharedString,
    pub dismiss: SharedString,
    pub open_url: SharedString,
    pub busy: bool,
    pub question: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WebDavForm {
    pub server: SharedString,
    pub user: SharedString,
    pub pass: SharedString,
    pub folder: SharedString,
    pub device: SharedString,
    pub device_placeholder: SharedString,
    pub use_proxy: bool,
}

/// MainWindow's properties.
pub struct MainWindowProps {
    pub window_icon: Image,
    pub groups: ModelRc<GroupItem>,
    pub current_group: i32,
    pub profiles: ModelRc<ProfileRow>,
    pub profile_columns: ModelRc<TableColumn>,
    pub profile_services_column: i32,
    pub profile_table: ProfilesTableState,
    pub can_start: bool,
    pub bottom_tab: i32,
    pub log_rows: ModelRc<LogRow>,
    pub log_state: LogPaneState,
    pub log_surface: Brush,
    pub log_on_surface: Brush,
    pub conn_rows: ModelRc<ConnRow>,
    pub conn_state: ConnPaneState,
    pub conn_user_widths: ModelRc<f32>,
    pub conn_rules: ConnRulesState,
    pub conn_rules_search: SharedString,
    pub current_profile: i32,
    pub running_label: SharedString,
    pub running_tip: SharedString,
    pub inbound_label: SharedString,
    pub inbound_tip: SharedString,
    pub move_targets: ModelRc<MoveTarget>,
    pub speed_label: SharedString,
    pub ss_state: i32,
    pub ss_mode: i32,
    pub ss_lock: i32,
    pub ss_tip: SharedString,
    pub bottom_fraction: f32,
    pub splitter_height: f32,
    pub profile_first_visible: i32,
    pub about_open: bool,
    pub about_view: AboutView,
    pub tp_open: bool,
    pub tp_view: TrayPickerView,
    pub tp_items: ModelRc<PickerItem>,
    pub tp_query: SharedString,
    pub tp_current: i32,
    pub tab_drag_from: i32,
    pub tab_drag_x: f32,
    pub tab_drop_target: i32,
    pub running: bool,
    pub busy: bool,
    pub tun: bool,
    pub system_proxy: bool,
    pub remember_last: bool,
    pub autorun: bool,
    pub allow_lan: bool,
    pub prompt_kind: SharedString,
    pub prompt_title: SharedString,
    pub prompt_label1: SharedString,
    pub prompt_label2: SharedString,
    pub prompt_text1: SharedString,
    pub prompt_text2: SharedString,
    pub group_dialog_open: bool,
    pub group_dialog: GroupDialogData,
    pub qr_title: SharedString,
    pub qr_code: Image,
    pub qr_link: SharedString,
    pub qr_deep: bool,
    pub qr_plain: bool,
    pub qr_error: SharedString,
    pub wf_open: bool,
    pub wf_status: SharedString,
    pub wf_status_role: SharedString,
    pub wf_detail: SharedString,
    pub wf_running: bool,
    pub wf_progress: f32,
    pub wf_progress_text: SharedString,
    pub wf_found_text: SharedString,
    pub wf_notices: SharedString,
    pub wf_rows: ModelRc<ModelRc<StandardListViewItem>>,
    pub wf_row: i32,
    pub wf_run_text: SharedString,
    pub wf_run_enabled: bool,
    pub warp_finder_available: bool,
    pub sub_card: SubCard,
    pub sub_details_title: SharedString,
    pub sub_details_rows: ModelRc<SubDetailRow>,
    pub sub_details_announcement: SharedString,
    pub sub_details_website: bool,
    pub sub_details_support: bool,
    pub ga_open: bool,
    pub ga_form: GroupAdvancedForm,
    pub ga_view: GroupAdvancedView,
    pub ga_types: ModelRc<GroupAdvancedType>,
    pub settings_extra_buttons: ModelRc<SharedString>,
    pub update_title: SharedString,
    pub update_heading: SharedString,
    pub update_notes: ModelRc<NoteLine>,
    pub update_notice: SharedString,
    pub update_can_update: bool,
    pub updater_available: bool,
    pub viewer_title: SharedString,
    pub viewer_tabs: ModelRc<SharedString>,
    pub viewer_texts: ModelRc<SharedString>,
    pub viewer_current: i32,
    pub theme: ThemeColors,
    pub system_scheme: ColorScheme,
    pub system_scheme_saved: bool,
    pub log_font_family: SharedString,
    pub log_font_size: f32,
    pub palette_open: bool,
    pub palette_rows: ModelRc<PaletteRow>,
    pub palette_query: SharedString,
    pub palette_current: i32,
    pub rt_open: bool,
    pub rt_running: bool,
    pub rt_scope: SharedString,
    pub rt_routes: ModelRc<SharedString>,
    pub rt_route_index: i32,
    pub rt_process: SharedString,
    pub rt_domain: SharedString,
    pub rt_ip: SharedString,
    pub rt_port: SharedString,
    pub rt_network: i32,
    pub rt_protocol: i32,
    pub rt_busy: bool,
    pub rt_headline: SharedString,
    pub rt_summary: SharedString,
    pub rt_skipped: SharedString,
    pub rt_steps: ModelRc<ModelRc<StandardListViewItem>>,
    pub as_open: bool,
    pub as_view: AsView,
    pub as_row: i32,
    pub as_only_problems: bool,
    pub stats_open: bool,
    pub stats_period: i32,
    pub stats_profiles: ModelRc<ModelRc<StandardListViewItem>>,
    pub stats_apps: ModelRc<ModelRc<StandardListViewItem>>,
    pub stats_note: SharedString,
    pub stats_bars: ModelRc<TrafficBar>,
    pub stats_grid: ModelRc<SharedString>,
    pub stats_summary: SharedString,
    pub stats_tab: i32,
    pub otp_open: bool,
    pub otp_rows: ModelRc<OtpRow>,
    pub otp_codes_open: bool,
    pub otp_codes_query: SharedString,
    pub otp_codes_rows: ModelRc<OtpRow>,
    pub otp_codes_empty: SharedString,
    pub otp_codes_note: SharedString,
    pub otp_editing: bool,
    pub otp_form: OtpForm,
    pub otp_drop_row: i32,
    pub otp_import_mode: SharedString,
    pub otp_import_text: SharedString,
    pub vpn_auth: VpnAuthView,
    pub vpn_auth_fields: ModelRc<VpnAuthField>,
    pub backup_open: bool,
    pub backup_create_parts: BackupParts,
    pub backup_create_path: SharedString,
    pub backup_restore_path: SharedString,
    pub backup_restore_ready: bool,
    pub backup_restore_header: SharedString,
    pub backup_restore_available: BackupParts,
    pub backup_restore_parts: BackupParts,
    pub webdav_page: SharedString,
    pub webdav_busy: SharedString,
    pub webdav_testing: bool,
    pub webdav_form: WebDavForm,
    pub webdav_rows: ModelRc<ModelRc<StandardListViewItem>>,
    pub webdav_note: SharedString,
    pub webdav_current: i32,
    pub current_pinned: bool,
    pub group_sorted: bool,
    pub filter_open: bool,
    pub filter_type: SharedString,
    pub filter_address: SharedString,
    pub filter_name: SharedString,
    pub filter_test: SharedString,
    pub stat_rows: ModelRc<StatRow>,
    pub stat_services: StatServices,
    pub stat_cpu: Spark,
    pub stat_ram: Spark,
    pub stat_endpoints: ModelRc<EndpointRow>,
    pub stat_endpoint_selected: SharedString,
    pub stat_scroll: f32,
    pub stat_spark_width: f32,
    pub stat_spark_height: f32,
    pub pp_title: SharedString,
    pub pp_rows: ModelRc<PickerRow>,
    pub pp_status: SharedString,
    pub pp_summary: SharedString,
    pub pp_ok_text: SharedString,
    pub pp_ok_enabled: bool,
    pub pp_loading: bool,
    pub pp_search: SharedString,
    pub pp_scope: i32,
    pub pp_typed: SharedString,
    pub ed_title: SharedString,
    pub ed_rows: ModelRc<EndpointDetailRow>,
    pub graph_lines: ModelRc<ChartLine>,
    pub graph_hover: ChartHover,
    pub graph_grid: ModelRc<GraphLine>,
    pub graph_legend: ModelRc<GraphLegendRow>,
    pub graph_columns_on: ModelRc<bool>,
    pub graph_empty: bool,
    pub graph_all_hidden: bool,
    pub graph_smooth: bool,
    pub graph_extras: bool,
    pub graph_stats_action: bool,
    pub graph_range: i32,
    pub graph_plot_width: f32,
    pub graph_plot_height: f32,
    pub editor_title: SharedString,
    pub form_title: SharedString,
    pub chain_open: bool,
    pub chain_view: ChainView,
    pub route_editor_open: bool,
    pub route_editor_view: RouteEditorView,
    pub form_sections: ModelRc<ProfileFormSection>,
    pub form_error: SharedString,
    pub form_scroll: f32,
    pub editor_modes: ModelRc<SharedString>,
    pub editor_mode: i32,
    pub editor_text: SharedString,
    pub editor_error: SharedString,
    pub editor_otp_entries: ModelRc<SharedString>,
    pub editor_otp_index: i32,
    pub je_title: SharedString,
    pub je_text: SharedString,
    pub je_view: JsonPaneView,
    pub adblock: bool,
    pub exit_warp: bool,
    pub routes_open: bool,
    pub route_rows: ModelRc<RouteRow>,
    pub routes_selected: i32,
    pub routes_update_text: SharedString,
    pub manage_groups_open: bool,
    pub managed_groups: ModelRc<ManagedGroup>,
    pub confirm_text: SharedString,
    pub confirm_action: SharedString,
    pub confirm_check: SharedString,
    pub confirm_checked: bool,
    pub settings_title: SharedString,
    pub settings_tabs: ModelRc<SharedString>,
    pub settings_tab: i32,
    pub settings_rows: ModelRc<SettingRow>,
    pub data_lines: ModelRc<DataLine>,
    pub data_tip: SharedString,
    pub as_available: bool,
    pub ipl_open: bool,
    pub ipl_rows: ModelRc<IpListRow>,
    pub ipl_current: i32,
    pub ipl_importing: bool,
    pub ipl_drop_row: i32,
    pub ipe_open: bool,
    pub ipe_view: IpEditView,
    pub ipe_name: SharedString,
    pub ipe_kind: i32,
    pub ipe_url: SharedString,
    pub ipe_auto_update: bool,
    pub ipe_interval: SharedString,
    pub ipe_entries: SharedString,
    pub si_open: bool,
    pub si_view: ScanView,
    pub si_base_lists: ModelRc<SharedString>,
    pub si_base_index: i32,
    pub si_stop_after: SharedString,
    pub si_concurrency: SharedString,
    pub si_rows: ModelRc<ScanResultRow>,
    pub sgp_kind: SharedString,
    pub sgp_title: SharedString,
    pub sgp_label: SharedString,
    pub sgp_multiline: bool,
    pub sgp_text: SharedString,
    pub scan_find_available: bool,
    pub message: SharedString,
    pub choice_title: SharedString,
    pub choice_text: SharedString,
    pub choice_buttons: ModelRc<ChoiceButton>,
}

impl Default for MainWindowProps {
    fn default() -> Self {
        Self {
            window_icon: Default::default(),
            groups: Default::default(),
            current_group: 0,
            profiles: Default::default(),
            profile_columns: ModelRc::from(vec![
                TableColumn {
                    title: crate::i18n::tr("Type").into(),
                    min_width: 90.0,
                    horizontal_stretch: 0.0,
                    ..Default::default()
                },
                TableColumn {
                    title: crate::i18n::tr("Address").into(),
                    min_width: 120.0,
                    horizontal_stretch: 1.0,
                    ..Default::default()
                },
                TableColumn {
                    title: crate::i18n::tr("Name").into(),
                    min_width: 140.0,
                    horizontal_stretch: 1.0,
                    ..Default::default()
                },
                TableColumn {
                    title: crate::i18n::tr("Latency").into(),
                    min_width: 90.0,
                    horizontal_stretch: 0.0,
                    ..Default::default()
                },
                TableColumn {
                    title: crate::i18n::tr("Traffic").into(),
                    min_width: 100.0,
                    horizontal_stretch: 0.0,
                    ..Default::default()
                },
            ]),
            profile_services_column: -1,
            profile_table: Default::default(),
            can_start: true,
            bottom_tab: Default::default(),
            log_rows: Default::default(),
            log_state: Default::default(),
            // Slint default: Palette.background
            log_surface: Default::default(),
            // Slint default: Palette.foreground
            log_on_surface: Default::default(),
            conn_rows: Default::default(),
            conn_state: Default::default(),
            conn_user_widths: ModelRc::from(vec![0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            conn_rules: Default::default(),
            conn_rules_search: Default::default(),
            current_profile: -1,
            running_label: "".into(),
            running_tip: "".into(),
            inbound_label: "".into(),
            inbound_tip: "".into(),
            move_targets: Default::default(),
            speed_label: "".into(),
            ss_state: Default::default(),
            ss_mode: Default::default(),
            ss_lock: Default::default(),
            ss_tip: Default::default(),
            bottom_fraction: 0.25,
            // Slint default: split.height
            splitter_height: Default::default(),
            // Slint default: table.first-visible-row
            profile_first_visible: Default::default(),
            about_open: Default::default(),
            about_view: Default::default(),
            tp_open: Default::default(),
            tp_view: Default::default(),
            tp_items: Default::default(),
            tp_query: Default::default(),
            tp_current: Default::default(),
            tab_drag_from: -1,
            tab_drag_x: -1.0,
            tab_drop_target: -1,
            running: false,
            busy: false,
            tun: false,
            system_proxy: false,
            remember_last: false,
            autorun: false,
            allow_lan: false,
            prompt_kind: "".into(),
            prompt_title: "".into(),
            prompt_label1: "".into(),
            prompt_label2: "".into(),
            prompt_text1: "".into(),
            prompt_text2: "".into(),
            group_dialog_open: false,
            group_dialog: Default::default(),
            qr_title: "".into(),
            qr_code: Default::default(),
            qr_link: Default::default(),
            qr_deep: Default::default(),
            qr_plain: Default::default(),
            qr_error: Default::default(),
            wf_open: false,
            wf_status: Default::default(),
            wf_status_role: Default::default(),
            wf_detail: Default::default(),
            wf_running: Default::default(),
            wf_progress: Default::default(),
            wf_progress_text: Default::default(),
            wf_found_text: Default::default(),
            wf_notices: Default::default(),
            wf_rows: Default::default(),
            wf_row: -1,
            wf_run_text: Default::default(),
            wf_run_enabled: true,
            warp_finder_available: Default::default(),
            sub_card: Default::default(),
            sub_details_title: "".into(),
            sub_details_rows: Default::default(),
            sub_details_announcement: Default::default(),
            sub_details_website: Default::default(),
            sub_details_support: Default::default(),
            ga_open: false,
            ga_form: Default::default(),
            ga_view: Default::default(),
            ga_types: Default::default(),
            settings_extra_buttons: Default::default(),
            update_title: "".into(),
            update_heading: Default::default(),
            update_notes: Default::default(),
            update_notice: Default::default(),
            update_can_update: Default::default(),
            updater_available: Default::default(),
            viewer_title: "".into(),
            viewer_tabs: Default::default(),
            viewer_texts: Default::default(),
            viewer_current: 0,
            theme: Default::default(),
            // Slint default: Palette.color-scheme
            system_scheme: Default::default(),
            system_scheme_saved: false,
            log_font_family: "monospace".into(),
            log_font_size: 12.0,
            palette_open: false,
            palette_rows: Default::default(),
            palette_query: Default::default(),
            palette_current: -1,
            rt_open: false,
            rt_running: Default::default(),
            rt_scope: Default::default(),
            rt_routes: Default::default(),
            rt_route_index: Default::default(),
            rt_process: Default::default(),
            rt_domain: Default::default(),
            rt_ip: Default::default(),
            rt_port: "443".into(),
            rt_network: Default::default(),
            rt_protocol: Default::default(),
            rt_busy: Default::default(),
            rt_headline: Default::default(),
            rt_summary: Default::default(),
            rt_skipped: Default::default(),
            rt_steps: Default::default(),
            as_open: false,
            as_view: Default::default(),
            as_row: -1,
            as_only_problems: Default::default(),
            stats_open: false,
            stats_period: 0,
            stats_profiles: Default::default(),
            stats_apps: Default::default(),
            stats_note: Default::default(),
            stats_bars: Default::default(),
            stats_grid: Default::default(),
            stats_summary: Default::default(),
            stats_tab: 0,
            otp_open: false,
            otp_rows: Default::default(),
            otp_codes_open: false,
            otp_codes_query: Default::default(),
            otp_codes_rows: Default::default(),
            otp_codes_empty: Default::default(),
            otp_codes_note: Default::default(),
            otp_editing: Default::default(),
            otp_form: Default::default(),
            otp_drop_row: -1,
            otp_import_mode: Default::default(),
            otp_import_text: Default::default(),
            vpn_auth: Default::default(),
            vpn_auth_fields: Default::default(),
            backup_open: false,
            backup_create_parts: Default::default(),
            backup_create_path: Default::default(),
            backup_restore_path: Default::default(),
            backup_restore_ready: Default::default(),
            backup_restore_header: Default::default(),
            backup_restore_available: Default::default(),
            backup_restore_parts: Default::default(),
            webdav_page: "".into(),
            webdav_busy: "".into(),
            webdav_testing: Default::default(),
            webdav_form: Default::default(),
            webdav_rows: Default::default(),
            webdav_note: Default::default(),
            webdav_current: -1,
            current_pinned: Default::default(),
            group_sorted: Default::default(),
            filter_open: false,
            filter_type: Default::default(),
            filter_address: Default::default(),
            filter_name: Default::default(),
            filter_test: Default::default(),
            stat_rows: Default::default(),
            stat_services: Default::default(),
            stat_cpu: Default::default(),
            stat_ram: Default::default(),
            stat_endpoints: Default::default(),
            stat_endpoint_selected: Default::default(),
            stat_scroll: Default::default(),
            // Slint default: runtime-stats.spark-width
            stat_spark_width: Default::default(),
            // Slint default: runtime-stats.spark-height
            stat_spark_height: Default::default(),
            pp_title: Default::default(),
            pp_rows: Default::default(),
            pp_status: Default::default(),
            pp_summary: Default::default(),
            pp_ok_text: Default::default(),
            pp_ok_enabled: Default::default(),
            pp_loading: Default::default(),
            pp_search: Default::default(),
            pp_scope: Default::default(),
            pp_typed: Default::default(),
            ed_title: Default::default(),
            ed_rows: Default::default(),
            graph_lines: Default::default(),
            graph_hover: Default::default(),
            graph_grid: Default::default(),
            graph_legend: Default::default(),
            graph_columns_on: ModelRc::from(vec![true, true]),
            graph_empty: true,
            graph_all_hidden: Default::default(),
            graph_smooth: true,
            graph_extras: Default::default(),
            graph_stats_action: true,
            graph_range: 1,
            // Slint default: graph.plot-width
            graph_plot_width: Default::default(),
            // Slint default: graph.plot-height
            graph_plot_height: Default::default(),
            editor_title: "".into(),
            form_title: "".into(),
            chain_open: Default::default(),
            chain_view: Default::default(),
            route_editor_open: Default::default(),
            route_editor_view: Default::default(),
            form_sections: Default::default(),
            form_error: Default::default(),
            form_scroll: Default::default(),
            editor_modes: Default::default(),
            editor_mode: Default::default(),
            editor_text: Default::default(),
            editor_error: Default::default(),
            editor_otp_entries: Default::default(),
            editor_otp_index: Default::default(),
            je_title: Default::default(),
            je_text: Default::default(),
            je_view: Default::default(),
            adblock: Default::default(),
            exit_warp: Default::default(),
            routes_open: false,
            route_rows: Default::default(),
            routes_selected: -1,
            routes_update_text: "".into(),
            manage_groups_open: false,
            managed_groups: Default::default(),
            confirm_text: "".into(),
            confirm_action: "".into(),
            confirm_check: "".into(),
            confirm_checked: false,
            settings_title: "".into(),
            settings_tabs: Default::default(),
            settings_tab: Default::default(),
            settings_rows: Default::default(),
            data_lines: Default::default(),
            data_tip: Default::default(),
            as_available: Default::default(),
            ipl_open: false,
            ipl_rows: Default::default(),
            ipl_current: -1,
            ipl_importing: Default::default(),
            ipl_drop_row: -1,
            ipe_open: false,
            ipe_view: Default::default(),
            ipe_name: Default::default(),
            ipe_kind: Default::default(),
            ipe_url: Default::default(),
            ipe_auto_update: Default::default(),
            ipe_interval: Default::default(),
            ipe_entries: Default::default(),
            si_open: false,
            si_view: Default::default(),
            si_base_lists: Default::default(),
            si_base_index: Default::default(),
            si_stop_after: Default::default(),
            si_concurrency: Default::default(),
            si_rows: Default::default(),
            sgp_kind: "".into(),
            sgp_title: Default::default(),
            sgp_label: Default::default(),
            sgp_multiline: Default::default(),
            sgp_text: Default::default(),
            scan_find_available: Default::default(),
            message: "".into(),
            choice_title: "".into(),
            choice_text: "".into(),
            choice_buttons: Default::default(),
        }
    }
}

#[derive(Default)]
pub struct MainWindowCallbacks {
    pub log_action: Option<Box<dyn Fn(SharedString)>>,
    pub conn_action: Option<Box<dyn Fn(SharedString)>>,
    pub scroll_profiles_to: Option<Box<dyn Fn(i32)>>,
    pub group_dialog_accepted: Option<Box<dyn Fn()>>,
    pub group_dialog_button: Option<Box<dyn Fn(SharedString)>>,
    pub group_dialog_url_edited: Option<Box<dyn Fn(SharedString)>>,
    pub qr_deep_toggled: Option<Box<dyn Fn(bool)>>,
    pub viewer_copy: Option<Box<dyn Fn(SharedString)>>,
    pub key_shortcut: Option<Box<dyn Fn(SharedString, bool, bool, bool, bool) -> bool>>,
    pub palette_edited: Option<Box<dyn Fn(SharedString)>>,
    pub palette_moved: Option<Box<dyn Fn(i32)>>,
    pub palette_activated: Option<Box<dyn Fn(i32)>>,
    pub otp_clicked: Option<Box<dyn Fn(SharedString, i32)>>,
    pub otp_form_changed: Option<Box<dyn Fn()>>,
    pub otp_form_accepted: Option<Box<dyn Fn()>>,
    pub sort_column: Option<Box<dyn Fn(i32)>>,
    pub filter_changed: Option<Box<dyn Fn()>>,
    pub stat_spark_hovered: Option<Box<dyn Fn(i32, f32, f32)>>,
    pub graph_hovered: Option<Box<dyn Fn(f32, f32)>>,
    pub form_edited: Option<Box<dyn Fn(i32, SharedString)>>,
    pub form_toggled: Option<Box<dyn Fn(i32, bool)>>,
    pub form_chosen: Option<Box<dyn Fn(i32, i32)>>,
    pub form_accepted: Option<Box<dyn Fn()>>,
    pub form_json: Option<Box<dyn Fn()>>,
    pub editor_mode_chosen: Option<Box<dyn Fn(i32)>>,
    pub editor_accepted: Option<Box<dyn Fn()>>,
    pub routes_clicked: Option<Box<dyn Fn(SharedString, i32)>>,
    pub manage_groups_clicked: Option<Box<dyn Fn(SharedString, i32)>>,
    pub settings_tab_selected: Option<Box<dyn Fn(i32)>>,
    pub settings_text_edited: Option<Box<dyn Fn(i32, SharedString)>>,
    pub settings_key_recorded: Option<Box<dyn Fn(i32, SharedString, bool, bool, bool, bool)>>,
    pub settings_toggled: Option<Box<dyn Fn(i32, bool)>>,
    pub settings_chosen: Option<Box<dyn Fn(i32, i32)>>,
    pub settings_accepted: Option<Box<dyn Fn()>>,
    pub action: Option<Box<dyn Fn(SharedString)>>,
    pub group_selected: Option<Box<dyn Fn(i32)>>,
    pub start_stop: Option<Box<dyn Fn()>>,
    pub tun_toggled: Option<Box<dyn Fn(bool)>>,
    pub system_proxy_toggled: Option<Box<dyn Fn(bool)>>,
    pub prompt_accepted: Option<Box<dyn Fn(SharedString, SharedString, SharedString)>>,
}

/// The `Completions` global's properties.
pub struct CompletionsProps {
    pub revision: i32,
    pub debug_source: SharedString,
    pub debug_text: SharedString,
    pub debug_serial: i32,
}

impl Default for CompletionsProps {
    fn default() -> Self {
        Self {
            revision: Default::default(),
            debug_source: Default::default(),
            debug_text: Default::default(),
            debug_serial: Default::default(),
        }
    }
}

#[derive(Default)]
pub struct CompletionsCallbacks {
    pub matches:
        Option<Box<dyn Fn(SharedString, SharedString, i32, i32) -> ModelRc<CompletionRow>>>,
    pub wanted: Option<Box<dyn Fn(SharedString)>>,
}

/// The `DiagnosticsState` global's properties.
pub struct DiagnosticsStateProps {
    pub contention: bool,
    pub trace: bool,
    pub include_logs: bool,
    pub busy: bool,
    pub stopping: bool,
    pub can_start: bool,
    pub start_tip: SharedString,
    pub progress: f32,
    pub indeterminate: bool,
    pub status: SharedString,
    pub status_tone: i32,
    pub can_show: bool,
    pub logs_status: SharedString,
    pub logs_failed: bool,
    pub saving: bool,
    pub save_path: SharedString,
}

impl Default for DiagnosticsStateProps {
    fn default() -> Self {
        Self {
            contention: Default::default(),
            trace: Default::default(),
            include_logs: Default::default(),
            busy: Default::default(),
            stopping: Default::default(),
            can_start: Default::default(),
            start_tip: Default::default(),
            progress: Default::default(),
            indeterminate: Default::default(),
            status: Default::default(),
            status_tone: Default::default(),
            can_show: Default::default(),
            logs_status: Default::default(),
            logs_failed: Default::default(),
            saving: Default::default(),
            save_path: Default::default(),
        }
    }
}

#[derive(Default)]
pub struct DiagnosticsStateCallbacks {
    pub action: Option<Box<dyn Fn(SharedString)>>,
}

/// The `RouteEditorMetrics` global's properties.
pub struct RouteEditorMetricsProps {
    pub row_height: f32,
}

impl Default for RouteEditorMetricsProps {
    fn default() -> Self {
        Self { row_height: 34.0 }
    }
}

#[derive(Default)]
pub struct RouteEditorMetricsCallbacks {}

/// The `ServiceTones` global's properties.
pub struct ServiceTonesProps {
    pub success: Color,
    pub warning: Color,
    pub danger: Color,
    pub muted: Color,
}

impl Default for ServiceTonesProps {
    fn default() -> Self {
        Self {
            success: Color::hex(0x30a46c),
            warning: Color::hex(0xe08600),
            danger: Color::hex(0xe5484d),
            // Slint default: Palette.color-scheme == ColorScheme.dark ? #707070 : #a0a0a0
            muted: Default::default(),
        }
    }
}

#[derive(Default)]
pub struct ServiceTonesCallbacks {}

/// The `SettingsReveal` global's properties.
pub struct SettingsRevealProps {
    pub row: i32,
    pub serial: i32,
}

impl Default for SettingsRevealProps {
    fn default() -> Self {
        Self {
            row: -1,
            serial: Default::default(),
        }
    }
}

#[derive(Default)]
pub struct SettingsRevealCallbacks {}

/// The `StatTones` global's properties.
pub struct StatTonesProps {
    pub ok: Color,
    pub bad: Color,
    pub accent: Color,
}

impl Default for StatTonesProps {
    fn default() -> Self {
        Self {
            ok: Color::hex(0x34c98a),
            bad: Color::hex(0xc62828),
            accent: Color::hex(0x4f8af7),
        }
    }
}

#[derive(Default)]
pub struct StatTonesCallbacks {}

/// Properties and callbacks of one component or global.
pub struct Holder<P, C> {
    pub props: std::cell::RefCell<P>,
    pub callbacks: std::cell::RefCell<C>,
}

impl<P: Default, C: Default> Default for Holder<P, C> {
    fn default() -> Self {
        Self {
            props: Default::default(),
            callbacks: Default::default(),
        }
    }
}

/// Every global, kept with the window.
#[derive(Default)]
pub struct Globals {
    pub completions: Completions,
    pub diagnostics_state: DiagnosticsState,
    pub route_editor_metrics: RouteEditorMetrics,
    pub service_tones: ServiceTones,
    pub settings_reveal: SettingsReveal,
    pub stat_tones: StatTones,
}

/// The `Completions` global.
#[derive(Default)]
pub struct Completions {
    pub(super) inner: Holder<CompletionsProps, CompletionsCallbacks>,
}

impl Completions {
    fn changed(&self) {
        super::core::request_repaint();
    }
    pub fn set_revision(&self, value: i32) {
        self.inner.props.borrow_mut().revision = value;
        self.changed();
    }
    pub fn get_revision(&self) -> i32 {
        self.inner.props.borrow().revision.clone()
    }
    pub fn set_debug_source(&self, value: SharedString) {
        self.inner.props.borrow_mut().debug_source = value;
        self.changed();
    }
    pub fn get_debug_source(&self) -> SharedString {
        self.inner.props.borrow().debug_source.clone()
    }
    pub fn set_debug_text(&self, value: SharedString) {
        self.inner.props.borrow_mut().debug_text = value;
        self.changed();
    }
    pub fn get_debug_text(&self) -> SharedString {
        self.inner.props.borrow().debug_text.clone()
    }
    pub fn set_debug_serial(&self, value: i32) {
        self.inner.props.borrow_mut().debug_serial = value;
        self.changed();
    }
    pub fn get_debug_serial(&self) -> i32 {
        self.inner.props.borrow().debug_serial.clone()
    }
    pub fn on_matches(
        &self,
        f: impl Fn(SharedString, SharedString, i32, i32) -> ModelRc<CompletionRow> + 'static,
    ) {
        self.inner.callbacks.borrow_mut().matches = Some(Box::new(f));
    }
    pub fn invoke_matches(
        &self,
        a0: SharedString,
        a1: SharedString,
        a2: i32,
        a3: i32,
    ) -> ModelRc<CompletionRow> {
        let cbs = self.inner.callbacks.borrow();
        match cbs.matches.as_ref() {
            Some(f) => f(a0, a1, a2, a3),
            None => Default::default(),
        }
    }
    pub fn on_wanted(&self, f: impl Fn(SharedString) + 'static) {
        self.inner.callbacks.borrow_mut().wanted = Some(Box::new(f));
    }
    pub fn invoke_wanted(&self, a0: SharedString) {
        let cbs = self.inner.callbacks.borrow();
        match cbs.wanted.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
}

impl GlobalAccess for Completions {
    fn get(globals: &Globals) -> &Self {
        &globals.completions
    }
}

/// The `DiagnosticsState` global.
#[derive(Default)]
pub struct DiagnosticsState {
    pub(super) inner: Holder<DiagnosticsStateProps, DiagnosticsStateCallbacks>,
}

impl DiagnosticsState {
    fn changed(&self) {
        super::core::request_repaint();
    }
    pub fn set_contention(&self, value: bool) {
        self.inner.props.borrow_mut().contention = value;
        self.changed();
    }
    pub fn get_contention(&self) -> bool {
        self.inner.props.borrow().contention.clone()
    }
    pub fn set_trace(&self, value: bool) {
        self.inner.props.borrow_mut().trace = value;
        self.changed();
    }
    pub fn get_trace(&self) -> bool {
        self.inner.props.borrow().trace.clone()
    }
    pub fn set_include_logs(&self, value: bool) {
        self.inner.props.borrow_mut().include_logs = value;
        self.changed();
    }
    pub fn get_include_logs(&self) -> bool {
        self.inner.props.borrow().include_logs.clone()
    }
    pub fn set_busy(&self, value: bool) {
        self.inner.props.borrow_mut().busy = value;
        self.changed();
    }
    pub fn get_busy(&self) -> bool {
        self.inner.props.borrow().busy.clone()
    }
    pub fn set_stopping(&self, value: bool) {
        self.inner.props.borrow_mut().stopping = value;
        self.changed();
    }
    pub fn get_stopping(&self) -> bool {
        self.inner.props.borrow().stopping.clone()
    }
    pub fn set_can_start(&self, value: bool) {
        self.inner.props.borrow_mut().can_start = value;
        self.changed();
    }
    pub fn get_can_start(&self) -> bool {
        self.inner.props.borrow().can_start.clone()
    }
    pub fn set_start_tip(&self, value: SharedString) {
        self.inner.props.borrow_mut().start_tip = value;
        self.changed();
    }
    pub fn get_start_tip(&self) -> SharedString {
        self.inner.props.borrow().start_tip.clone()
    }
    pub fn set_progress(&self, value: f32) {
        self.inner.props.borrow_mut().progress = value;
        self.changed();
    }
    pub fn get_progress(&self) -> f32 {
        self.inner.props.borrow().progress.clone()
    }
    pub fn set_indeterminate(&self, value: bool) {
        self.inner.props.borrow_mut().indeterminate = value;
        self.changed();
    }
    pub fn get_indeterminate(&self) -> bool {
        self.inner.props.borrow().indeterminate.clone()
    }
    pub fn set_status(&self, value: SharedString) {
        self.inner.props.borrow_mut().status = value;
        self.changed();
    }
    pub fn get_status(&self) -> SharedString {
        self.inner.props.borrow().status.clone()
    }
    pub fn set_status_tone(&self, value: i32) {
        self.inner.props.borrow_mut().status_tone = value;
        self.changed();
    }
    pub fn get_status_tone(&self) -> i32 {
        self.inner.props.borrow().status_tone.clone()
    }
    pub fn set_can_show(&self, value: bool) {
        self.inner.props.borrow_mut().can_show = value;
        self.changed();
    }
    pub fn get_can_show(&self) -> bool {
        self.inner.props.borrow().can_show.clone()
    }
    pub fn set_logs_status(&self, value: SharedString) {
        self.inner.props.borrow_mut().logs_status = value;
        self.changed();
    }
    pub fn get_logs_status(&self) -> SharedString {
        self.inner.props.borrow().logs_status.clone()
    }
    pub fn set_logs_failed(&self, value: bool) {
        self.inner.props.borrow_mut().logs_failed = value;
        self.changed();
    }
    pub fn get_logs_failed(&self) -> bool {
        self.inner.props.borrow().logs_failed.clone()
    }
    pub fn set_saving(&self, value: bool) {
        self.inner.props.borrow_mut().saving = value;
        self.changed();
    }
    pub fn get_saving(&self) -> bool {
        self.inner.props.borrow().saving.clone()
    }
    pub fn set_save_path(&self, value: SharedString) {
        self.inner.props.borrow_mut().save_path = value;
        self.changed();
    }
    pub fn get_save_path(&self) -> SharedString {
        self.inner.props.borrow().save_path.clone()
    }
    pub fn on_action(&self, f: impl Fn(SharedString) + 'static) {
        self.inner.callbacks.borrow_mut().action = Some(Box::new(f));
    }
    pub fn invoke_action(&self, a0: SharedString) {
        let cbs = self.inner.callbacks.borrow();
        match cbs.action.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
}

impl GlobalAccess for DiagnosticsState {
    fn get(globals: &Globals) -> &Self {
        &globals.diagnostics_state
    }
}

/// The `RouteEditorMetrics` global.
#[derive(Default)]
pub struct RouteEditorMetrics {
    pub(super) inner: Holder<RouteEditorMetricsProps, RouteEditorMetricsCallbacks>,
}

impl RouteEditorMetrics {
    fn changed(&self) {
        super::core::request_repaint();
    }
    pub fn set_row_height(&self, value: f32) {
        self.inner.props.borrow_mut().row_height = value;
        self.changed();
    }
    pub fn get_row_height(&self) -> f32 {
        self.inner.props.borrow().row_height.clone()
    }
}

impl GlobalAccess for RouteEditorMetrics {
    fn get(globals: &Globals) -> &Self {
        &globals.route_editor_metrics
    }
}

/// The `ServiceTones` global.
#[derive(Default)]
pub struct ServiceTones {
    pub(super) inner: Holder<ServiceTonesProps, ServiceTonesCallbacks>,
}

impl ServiceTones {
    fn changed(&self) {
        super::core::request_repaint();
    }
    pub fn set_success(&self, value: Color) {
        self.inner.props.borrow_mut().success = value;
        self.changed();
    }
    pub fn get_success(&self) -> Color {
        self.inner.props.borrow().success.clone()
    }
    pub fn set_warning(&self, value: Color) {
        self.inner.props.borrow_mut().warning = value;
        self.changed();
    }
    pub fn get_warning(&self) -> Color {
        self.inner.props.borrow().warning.clone()
    }
    pub fn set_danger(&self, value: Color) {
        self.inner.props.borrow_mut().danger = value;
        self.changed();
    }
    pub fn get_danger(&self) -> Color {
        self.inner.props.borrow().danger.clone()
    }
    pub fn set_muted(&self, value: Color) {
        self.inner.props.borrow_mut().muted = value;
        self.changed();
    }
    pub fn get_muted(&self) -> Color {
        self.inner.props.borrow().muted.clone()
    }
}

impl GlobalAccess for ServiceTones {
    fn get(globals: &Globals) -> &Self {
        &globals.service_tones
    }
}

/// The `SettingsReveal` global.
#[derive(Default)]
pub struct SettingsReveal {
    pub(super) inner: Holder<SettingsRevealProps, SettingsRevealCallbacks>,
}

impl SettingsReveal {
    fn changed(&self) {
        super::core::request_repaint();
    }
    pub fn set_row(&self, value: i32) {
        self.inner.props.borrow_mut().row = value;
        self.changed();
    }
    pub fn get_row(&self) -> i32 {
        self.inner.props.borrow().row.clone()
    }
    pub fn set_serial(&self, value: i32) {
        self.inner.props.borrow_mut().serial = value;
        self.changed();
    }
    pub fn get_serial(&self) -> i32 {
        self.inner.props.borrow().serial.clone()
    }
}

impl GlobalAccess for SettingsReveal {
    fn get(globals: &Globals) -> &Self {
        &globals.settings_reveal
    }
}

/// The `StatTones` global.
#[derive(Default)]
pub struct StatTones {
    pub(super) inner: Holder<StatTonesProps, StatTonesCallbacks>,
}

impl StatTones {
    fn changed(&self) {
        super::core::request_repaint();
    }
    pub fn set_ok(&self, value: Color) {
        self.inner.props.borrow_mut().ok = value;
        self.changed();
    }
    pub fn get_ok(&self) -> Color {
        self.inner.props.borrow().ok.clone()
    }
    pub fn set_bad(&self, value: Color) {
        self.inner.props.borrow_mut().bad = value;
        self.changed();
    }
    pub fn get_bad(&self) -> Color {
        self.inner.props.borrow().bad.clone()
    }
    pub fn set_accent(&self, value: Color) {
        self.inner.props.borrow_mut().accent = value;
        self.changed();
    }
    pub fn get_accent(&self) -> Color {
        self.inner.props.borrow().accent.clone()
    }
}

impl GlobalAccess for StatTones {
    fn get(globals: &Globals) -> &Self {
        &globals.stat_tones
    }
}

impl super::core::MainWindow {
    pub fn set_window_icon(&self, value: Image) {
        self.state.props.borrow_mut().window_icon = value;
        self.changed();
    }
    pub fn get_window_icon(&self) -> Image {
        self.state.props.borrow().window_icon.clone()
    }
    pub fn set_groups(&self, value: ModelRc<GroupItem>) {
        self.state.props.borrow_mut().groups = value;
        self.changed();
    }
    pub fn get_groups(&self) -> ModelRc<GroupItem> {
        self.state.props.borrow().groups.clone()
    }
    pub fn set_current_group(&self, value: i32) {
        self.state.props.borrow_mut().current_group = value;
        self.changed();
    }
    pub fn get_current_group(&self) -> i32 {
        self.state.props.borrow().current_group.clone()
    }
    pub fn set_profiles(&self, value: ModelRc<ProfileRow>) {
        self.state.props.borrow_mut().profiles = value;
        self.changed();
    }
    pub fn get_profiles(&self) -> ModelRc<ProfileRow> {
        self.state.props.borrow().profiles.clone()
    }
    pub fn set_profile_columns(&self, value: ModelRc<TableColumn>) {
        self.state.props.borrow_mut().profile_columns = value;
        self.changed();
    }
    pub fn get_profile_columns(&self) -> ModelRc<TableColumn> {
        self.state.props.borrow().profile_columns.clone()
    }
    pub fn set_profile_services_column(&self, value: i32) {
        self.state.props.borrow_mut().profile_services_column = value;
        self.changed();
    }
    pub fn get_profile_services_column(&self) -> i32 {
        self.state.props.borrow().profile_services_column.clone()
    }
    pub fn set_profile_table(&self, value: ProfilesTableState) {
        self.state.props.borrow_mut().profile_table = value;
        self.changed();
    }
    pub fn get_profile_table(&self) -> ProfilesTableState {
        self.state.props.borrow().profile_table.clone()
    }
    pub fn set_can_start(&self, value: bool) {
        self.state.props.borrow_mut().can_start = value;
        self.changed();
    }
    pub fn get_can_start(&self) -> bool {
        self.state.props.borrow().can_start.clone()
    }
    pub fn set_bottom_tab(&self, value: i32) {
        self.state.props.borrow_mut().bottom_tab = value;
        self.changed();
    }
    pub fn get_bottom_tab(&self) -> i32 {
        self.state.props.borrow().bottom_tab.clone()
    }
    pub fn set_log_rows(&self, value: ModelRc<LogRow>) {
        self.state.props.borrow_mut().log_rows = value;
        self.changed();
    }
    pub fn get_log_rows(&self) -> ModelRc<LogRow> {
        self.state.props.borrow().log_rows.clone()
    }
    pub fn set_log_state(&self, value: LogPaneState) {
        self.state.props.borrow_mut().log_state = value;
        self.changed();
    }
    pub fn get_log_state(&self) -> LogPaneState {
        self.state.props.borrow().log_state.clone()
    }
    pub fn set_log_surface(&self, value: Brush) {
        self.state.props.borrow_mut().log_surface = value;
        self.changed();
    }
    pub fn get_log_surface(&self) -> Brush {
        self.state.props.borrow().log_surface.clone()
    }
    pub fn set_log_on_surface(&self, value: Brush) {
        self.state.props.borrow_mut().log_on_surface = value;
        self.changed();
    }
    pub fn get_log_on_surface(&self) -> Brush {
        self.state.props.borrow().log_on_surface.clone()
    }
    pub fn set_conn_rows(&self, value: ModelRc<ConnRow>) {
        self.state.props.borrow_mut().conn_rows = value;
        self.changed();
    }
    pub fn get_conn_rows(&self) -> ModelRc<ConnRow> {
        self.state.props.borrow().conn_rows.clone()
    }
    pub fn set_conn_state(&self, value: ConnPaneState) {
        self.state.props.borrow_mut().conn_state = value;
        self.changed();
    }
    pub fn get_conn_state(&self) -> ConnPaneState {
        self.state.props.borrow().conn_state.clone()
    }
    pub fn set_conn_user_widths(&self, value: ModelRc<f32>) {
        self.state.props.borrow_mut().conn_user_widths = value;
        self.changed();
    }
    pub fn get_conn_user_widths(&self) -> ModelRc<f32> {
        self.state.props.borrow().conn_user_widths.clone()
    }
    pub fn set_conn_rules(&self, value: ConnRulesState) {
        self.state.props.borrow_mut().conn_rules = value;
        self.changed();
    }
    pub fn get_conn_rules(&self) -> ConnRulesState {
        self.state.props.borrow().conn_rules.clone()
    }
    pub fn set_conn_rules_search(&self, value: SharedString) {
        self.state.props.borrow_mut().conn_rules_search = value;
        self.changed();
    }
    pub fn get_conn_rules_search(&self) -> SharedString {
        self.state.props.borrow().conn_rules_search.clone()
    }
    pub fn set_current_profile(&self, value: i32) {
        self.state.props.borrow_mut().current_profile = value;
        self.changed();
    }
    pub fn get_current_profile(&self) -> i32 {
        self.state.props.borrow().current_profile.clone()
    }
    pub fn set_running_label(&self, value: SharedString) {
        self.state.props.borrow_mut().running_label = value;
        self.changed();
    }
    pub fn get_running_label(&self) -> SharedString {
        self.state.props.borrow().running_label.clone()
    }
    pub fn set_running_tip(&self, value: SharedString) {
        self.state.props.borrow_mut().running_tip = value;
        self.changed();
    }
    pub fn get_running_tip(&self) -> SharedString {
        self.state.props.borrow().running_tip.clone()
    }
    pub fn set_inbound_label(&self, value: SharedString) {
        self.state.props.borrow_mut().inbound_label = value;
        self.changed();
    }
    pub fn get_inbound_label(&self) -> SharedString {
        self.state.props.borrow().inbound_label.clone()
    }
    pub fn set_inbound_tip(&self, value: SharedString) {
        self.state.props.borrow_mut().inbound_tip = value;
        self.changed();
    }
    pub fn get_inbound_tip(&self) -> SharedString {
        self.state.props.borrow().inbound_tip.clone()
    }
    pub fn set_move_targets(&self, value: ModelRc<MoveTarget>) {
        self.state.props.borrow_mut().move_targets = value;
        self.changed();
    }
    pub fn get_move_targets(&self) -> ModelRc<MoveTarget> {
        self.state.props.borrow().move_targets.clone()
    }
    pub fn set_speed_label(&self, value: SharedString) {
        self.state.props.borrow_mut().speed_label = value;
        self.changed();
    }
    pub fn get_speed_label(&self) -> SharedString {
        self.state.props.borrow().speed_label.clone()
    }
    pub fn set_ss_state(&self, value: i32) {
        self.state.props.borrow_mut().ss_state = value;
        self.changed();
    }
    pub fn get_ss_state(&self) -> i32 {
        self.state.props.borrow().ss_state.clone()
    }
    pub fn set_ss_mode(&self, value: i32) {
        self.state.props.borrow_mut().ss_mode = value;
        self.changed();
    }
    pub fn get_ss_mode(&self) -> i32 {
        self.state.props.borrow().ss_mode.clone()
    }
    pub fn set_ss_lock(&self, value: i32) {
        self.state.props.borrow_mut().ss_lock = value;
        self.changed();
    }
    pub fn get_ss_lock(&self) -> i32 {
        self.state.props.borrow().ss_lock.clone()
    }
    pub fn set_ss_tip(&self, value: SharedString) {
        self.state.props.borrow_mut().ss_tip = value;
        self.changed();
    }
    pub fn get_ss_tip(&self) -> SharedString {
        self.state.props.borrow().ss_tip.clone()
    }
    pub fn set_bottom_fraction(&self, value: f32) {
        self.state.props.borrow_mut().bottom_fraction = value;
        self.changed();
    }
    pub fn get_bottom_fraction(&self) -> f32 {
        self.state.props.borrow().bottom_fraction.clone()
    }
    pub fn set_splitter_height(&self, value: f32) {
        self.state.props.borrow_mut().splitter_height = value;
        self.changed();
    }
    pub fn get_splitter_height(&self) -> f32 {
        self.state.props.borrow().splitter_height.clone()
    }
    pub fn set_profile_first_visible(&self, value: i32) {
        self.state.props.borrow_mut().profile_first_visible = value;
        self.changed();
    }
    pub fn get_profile_first_visible(&self) -> i32 {
        self.state.props.borrow().profile_first_visible.clone()
    }
    pub fn set_about_open(&self, value: bool) {
        self.state.props.borrow_mut().about_open = value;
        self.changed();
    }
    pub fn get_about_open(&self) -> bool {
        self.state.props.borrow().about_open.clone()
    }
    pub fn set_about_view(&self, value: AboutView) {
        self.state.props.borrow_mut().about_view = value;
        self.changed();
    }
    pub fn get_about_view(&self) -> AboutView {
        self.state.props.borrow().about_view.clone()
    }
    pub fn set_tp_open(&self, value: bool) {
        self.state.props.borrow_mut().tp_open = value;
        self.changed();
    }
    pub fn get_tp_open(&self) -> bool {
        self.state.props.borrow().tp_open.clone()
    }
    pub fn set_tp_view(&self, value: TrayPickerView) {
        self.state.props.borrow_mut().tp_view = value;
        self.changed();
    }
    pub fn get_tp_view(&self) -> TrayPickerView {
        self.state.props.borrow().tp_view.clone()
    }
    pub fn set_tp_items(&self, value: ModelRc<PickerItem>) {
        self.state.props.borrow_mut().tp_items = value;
        self.changed();
    }
    pub fn get_tp_items(&self) -> ModelRc<PickerItem> {
        self.state.props.borrow().tp_items.clone()
    }
    pub fn set_tp_query(&self, value: SharedString) {
        self.state.props.borrow_mut().tp_query = value;
        self.changed();
    }
    pub fn get_tp_query(&self) -> SharedString {
        self.state.props.borrow().tp_query.clone()
    }
    pub fn set_tp_current(&self, value: i32) {
        self.state.props.borrow_mut().tp_current = value;
        self.changed();
    }
    pub fn get_tp_current(&self) -> i32 {
        self.state.props.borrow().tp_current.clone()
    }
    pub fn set_tab_drag_from(&self, value: i32) {
        self.state.props.borrow_mut().tab_drag_from = value;
        self.changed();
    }
    pub fn get_tab_drag_from(&self) -> i32 {
        self.state.props.borrow().tab_drag_from.clone()
    }
    pub fn set_tab_drag_x(&self, value: f32) {
        self.state.props.borrow_mut().tab_drag_x = value;
        self.changed();
    }
    pub fn get_tab_drag_x(&self) -> f32 {
        self.state.props.borrow().tab_drag_x.clone()
    }
    pub fn set_tab_drop_target(&self, value: i32) {
        self.state.props.borrow_mut().tab_drop_target = value;
        self.changed();
    }
    pub fn get_tab_drop_target(&self) -> i32 {
        self.state.props.borrow().tab_drop_target.clone()
    }
    pub fn set_running(&self, value: bool) {
        self.state.props.borrow_mut().running = value;
        self.changed();
    }
    pub fn get_running(&self) -> bool {
        self.state.props.borrow().running.clone()
    }
    pub fn set_busy(&self, value: bool) {
        self.state.props.borrow_mut().busy = value;
        self.changed();
    }
    pub fn get_busy(&self) -> bool {
        self.state.props.borrow().busy.clone()
    }
    pub fn set_tun(&self, value: bool) {
        self.state.props.borrow_mut().tun = value;
        self.changed();
    }
    pub fn get_tun(&self) -> bool {
        self.state.props.borrow().tun.clone()
    }
    pub fn set_system_proxy(&self, value: bool) {
        self.state.props.borrow_mut().system_proxy = value;
        self.changed();
    }
    pub fn get_system_proxy(&self) -> bool {
        self.state.props.borrow().system_proxy.clone()
    }
    pub fn set_remember_last(&self, value: bool) {
        self.state.props.borrow_mut().remember_last = value;
        self.changed();
    }
    pub fn get_remember_last(&self) -> bool {
        self.state.props.borrow().remember_last.clone()
    }
    pub fn set_autorun(&self, value: bool) {
        self.state.props.borrow_mut().autorun = value;
        self.changed();
    }
    pub fn get_autorun(&self) -> bool {
        self.state.props.borrow().autorun.clone()
    }
    pub fn set_allow_lan(&self, value: bool) {
        self.state.props.borrow_mut().allow_lan = value;
        self.changed();
    }
    pub fn get_allow_lan(&self) -> bool {
        self.state.props.borrow().allow_lan.clone()
    }
    pub fn set_prompt_kind(&self, value: SharedString) {
        self.state.props.borrow_mut().prompt_kind = value;
        self.changed();
    }
    pub fn get_prompt_kind(&self) -> SharedString {
        self.state.props.borrow().prompt_kind.clone()
    }
    pub fn set_prompt_title(&self, value: SharedString) {
        self.state.props.borrow_mut().prompt_title = value;
        self.changed();
    }
    pub fn get_prompt_title(&self) -> SharedString {
        self.state.props.borrow().prompt_title.clone()
    }
    pub fn set_prompt_label1(&self, value: SharedString) {
        self.state.props.borrow_mut().prompt_label1 = value;
        self.changed();
    }
    pub fn get_prompt_label1(&self) -> SharedString {
        self.state.props.borrow().prompt_label1.clone()
    }
    pub fn set_prompt_label2(&self, value: SharedString) {
        self.state.props.borrow_mut().prompt_label2 = value;
        self.changed();
    }
    pub fn get_prompt_label2(&self) -> SharedString {
        self.state.props.borrow().prompt_label2.clone()
    }
    pub fn set_prompt_text1(&self, value: SharedString) {
        self.state.props.borrow_mut().prompt_text1 = value;
        self.changed();
    }
    pub fn get_prompt_text1(&self) -> SharedString {
        self.state.props.borrow().prompt_text1.clone()
    }
    pub fn set_prompt_text2(&self, value: SharedString) {
        self.state.props.borrow_mut().prompt_text2 = value;
        self.changed();
    }
    pub fn get_prompt_text2(&self) -> SharedString {
        self.state.props.borrow().prompt_text2.clone()
    }
    pub fn set_group_dialog_open(&self, value: bool) {
        self.state.props.borrow_mut().group_dialog_open = value;
        self.changed();
    }
    pub fn get_group_dialog_open(&self) -> bool {
        self.state.props.borrow().group_dialog_open.clone()
    }
    pub fn set_group_dialog(&self, value: GroupDialogData) {
        self.state.props.borrow_mut().group_dialog = value;
        self.changed();
    }
    pub fn get_group_dialog(&self) -> GroupDialogData {
        self.state.props.borrow().group_dialog.clone()
    }
    pub fn set_qr_title(&self, value: SharedString) {
        self.state.props.borrow_mut().qr_title = value;
        self.changed();
    }
    pub fn get_qr_title(&self) -> SharedString {
        self.state.props.borrow().qr_title.clone()
    }
    pub fn set_qr_code(&self, value: Image) {
        self.state.props.borrow_mut().qr_code = value;
        self.changed();
    }
    pub fn get_qr_code(&self) -> Image {
        self.state.props.borrow().qr_code.clone()
    }
    pub fn set_qr_link(&self, value: SharedString) {
        self.state.props.borrow_mut().qr_link = value;
        self.changed();
    }
    pub fn get_qr_link(&self) -> SharedString {
        self.state.props.borrow().qr_link.clone()
    }
    pub fn set_qr_deep(&self, value: bool) {
        self.state.props.borrow_mut().qr_deep = value;
        self.changed();
    }
    pub fn get_qr_deep(&self) -> bool {
        self.state.props.borrow().qr_deep.clone()
    }
    pub fn set_qr_plain(&self, value: bool) {
        self.state.props.borrow_mut().qr_plain = value;
        self.changed();
    }
    pub fn get_qr_plain(&self) -> bool {
        self.state.props.borrow().qr_plain.clone()
    }
    pub fn set_qr_error(&self, value: SharedString) {
        self.state.props.borrow_mut().qr_error = value;
        self.changed();
    }
    pub fn get_qr_error(&self) -> SharedString {
        self.state.props.borrow().qr_error.clone()
    }
    pub fn set_wf_open(&self, value: bool) {
        self.state.props.borrow_mut().wf_open = value;
        self.changed();
    }
    pub fn get_wf_open(&self) -> bool {
        self.state.props.borrow().wf_open.clone()
    }
    pub fn set_wf_status(&self, value: SharedString) {
        self.state.props.borrow_mut().wf_status = value;
        self.changed();
    }
    pub fn get_wf_status(&self) -> SharedString {
        self.state.props.borrow().wf_status.clone()
    }
    pub fn set_wf_status_role(&self, value: SharedString) {
        self.state.props.borrow_mut().wf_status_role = value;
        self.changed();
    }
    pub fn get_wf_status_role(&self) -> SharedString {
        self.state.props.borrow().wf_status_role.clone()
    }
    pub fn set_wf_detail(&self, value: SharedString) {
        self.state.props.borrow_mut().wf_detail = value;
        self.changed();
    }
    pub fn get_wf_detail(&self) -> SharedString {
        self.state.props.borrow().wf_detail.clone()
    }
    pub fn set_wf_running(&self, value: bool) {
        self.state.props.borrow_mut().wf_running = value;
        self.changed();
    }
    pub fn get_wf_running(&self) -> bool {
        self.state.props.borrow().wf_running.clone()
    }
    pub fn set_wf_progress(&self, value: f32) {
        self.state.props.borrow_mut().wf_progress = value;
        self.changed();
    }
    pub fn get_wf_progress(&self) -> f32 {
        self.state.props.borrow().wf_progress.clone()
    }
    pub fn set_wf_progress_text(&self, value: SharedString) {
        self.state.props.borrow_mut().wf_progress_text = value;
        self.changed();
    }
    pub fn get_wf_progress_text(&self) -> SharedString {
        self.state.props.borrow().wf_progress_text.clone()
    }
    pub fn set_wf_found_text(&self, value: SharedString) {
        self.state.props.borrow_mut().wf_found_text = value;
        self.changed();
    }
    pub fn get_wf_found_text(&self) -> SharedString {
        self.state.props.borrow().wf_found_text.clone()
    }
    pub fn set_wf_notices(&self, value: SharedString) {
        self.state.props.borrow_mut().wf_notices = value;
        self.changed();
    }
    pub fn get_wf_notices(&self) -> SharedString {
        self.state.props.borrow().wf_notices.clone()
    }
    pub fn set_wf_rows(&self, value: ModelRc<ModelRc<StandardListViewItem>>) {
        self.state.props.borrow_mut().wf_rows = value;
        self.changed();
    }
    pub fn get_wf_rows(&self) -> ModelRc<ModelRc<StandardListViewItem>> {
        self.state.props.borrow().wf_rows.clone()
    }
    pub fn set_wf_row(&self, value: i32) {
        self.state.props.borrow_mut().wf_row = value;
        self.changed();
    }
    pub fn get_wf_row(&self) -> i32 {
        self.state.props.borrow().wf_row.clone()
    }
    pub fn set_wf_run_text(&self, value: SharedString) {
        self.state.props.borrow_mut().wf_run_text = value;
        self.changed();
    }
    pub fn get_wf_run_text(&self) -> SharedString {
        self.state.props.borrow().wf_run_text.clone()
    }
    pub fn set_wf_run_enabled(&self, value: bool) {
        self.state.props.borrow_mut().wf_run_enabled = value;
        self.changed();
    }
    pub fn get_wf_run_enabled(&self) -> bool {
        self.state.props.borrow().wf_run_enabled.clone()
    }
    pub fn set_warp_finder_available(&self, value: bool) {
        self.state.props.borrow_mut().warp_finder_available = value;
        self.changed();
    }
    pub fn get_warp_finder_available(&self) -> bool {
        self.state.props.borrow().warp_finder_available.clone()
    }
    pub fn set_sub_card(&self, value: SubCard) {
        self.state.props.borrow_mut().sub_card = value;
        self.changed();
    }
    pub fn get_sub_card(&self) -> SubCard {
        self.state.props.borrow().sub_card.clone()
    }
    pub fn set_sub_details_title(&self, value: SharedString) {
        self.state.props.borrow_mut().sub_details_title = value;
        self.changed();
    }
    pub fn get_sub_details_title(&self) -> SharedString {
        self.state.props.borrow().sub_details_title.clone()
    }
    pub fn set_sub_details_rows(&self, value: ModelRc<SubDetailRow>) {
        self.state.props.borrow_mut().sub_details_rows = value;
        self.changed();
    }
    pub fn get_sub_details_rows(&self) -> ModelRc<SubDetailRow> {
        self.state.props.borrow().sub_details_rows.clone()
    }
    pub fn set_sub_details_announcement(&self, value: SharedString) {
        self.state.props.borrow_mut().sub_details_announcement = value;
        self.changed();
    }
    pub fn get_sub_details_announcement(&self) -> SharedString {
        self.state.props.borrow().sub_details_announcement.clone()
    }
    pub fn set_sub_details_website(&self, value: bool) {
        self.state.props.borrow_mut().sub_details_website = value;
        self.changed();
    }
    pub fn get_sub_details_website(&self) -> bool {
        self.state.props.borrow().sub_details_website.clone()
    }
    pub fn set_sub_details_support(&self, value: bool) {
        self.state.props.borrow_mut().sub_details_support = value;
        self.changed();
    }
    pub fn get_sub_details_support(&self) -> bool {
        self.state.props.borrow().sub_details_support.clone()
    }
    pub fn set_ga_open(&self, value: bool) {
        self.state.props.borrow_mut().ga_open = value;
        self.changed();
    }
    pub fn get_ga_open(&self) -> bool {
        self.state.props.borrow().ga_open.clone()
    }
    pub fn set_ga_form(&self, value: GroupAdvancedForm) {
        self.state.props.borrow_mut().ga_form = value;
        self.changed();
    }
    pub fn get_ga_form(&self) -> GroupAdvancedForm {
        self.state.props.borrow().ga_form.clone()
    }
    pub fn set_ga_view(&self, value: GroupAdvancedView) {
        self.state.props.borrow_mut().ga_view = value;
        self.changed();
    }
    pub fn get_ga_view(&self) -> GroupAdvancedView {
        self.state.props.borrow().ga_view.clone()
    }
    pub fn set_ga_types(&self, value: ModelRc<GroupAdvancedType>) {
        self.state.props.borrow_mut().ga_types = value;
        self.changed();
    }
    pub fn get_ga_types(&self) -> ModelRc<GroupAdvancedType> {
        self.state.props.borrow().ga_types.clone()
    }
    pub fn set_settings_extra_buttons(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().settings_extra_buttons = value;
        self.changed();
    }
    pub fn get_settings_extra_buttons(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().settings_extra_buttons.clone()
    }
    pub fn set_update_title(&self, value: SharedString) {
        self.state.props.borrow_mut().update_title = value;
        self.changed();
    }
    pub fn get_update_title(&self) -> SharedString {
        self.state.props.borrow().update_title.clone()
    }
    pub fn set_update_heading(&self, value: SharedString) {
        self.state.props.borrow_mut().update_heading = value;
        self.changed();
    }
    pub fn get_update_heading(&self) -> SharedString {
        self.state.props.borrow().update_heading.clone()
    }
    pub fn set_update_notes(&self, value: ModelRc<NoteLine>) {
        self.state.props.borrow_mut().update_notes = value;
        self.changed();
    }
    pub fn get_update_notes(&self) -> ModelRc<NoteLine> {
        self.state.props.borrow().update_notes.clone()
    }
    pub fn set_update_notice(&self, value: SharedString) {
        self.state.props.borrow_mut().update_notice = value;
        self.changed();
    }
    pub fn get_update_notice(&self) -> SharedString {
        self.state.props.borrow().update_notice.clone()
    }
    pub fn set_update_can_update(&self, value: bool) {
        self.state.props.borrow_mut().update_can_update = value;
        self.changed();
    }
    pub fn get_update_can_update(&self) -> bool {
        self.state.props.borrow().update_can_update.clone()
    }
    pub fn set_updater_available(&self, value: bool) {
        self.state.props.borrow_mut().updater_available = value;
        self.changed();
    }
    pub fn get_updater_available(&self) -> bool {
        self.state.props.borrow().updater_available.clone()
    }
    pub fn set_viewer_title(&self, value: SharedString) {
        self.state.props.borrow_mut().viewer_title = value;
        self.changed();
    }
    pub fn get_viewer_title(&self) -> SharedString {
        self.state.props.borrow().viewer_title.clone()
    }
    pub fn set_viewer_tabs(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().viewer_tabs = value;
        self.changed();
    }
    pub fn get_viewer_tabs(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().viewer_tabs.clone()
    }
    pub fn set_viewer_texts(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().viewer_texts = value;
        self.changed();
    }
    pub fn get_viewer_texts(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().viewer_texts.clone()
    }
    pub fn set_viewer_current(&self, value: i32) {
        self.state.props.borrow_mut().viewer_current = value;
        self.changed();
    }
    pub fn get_viewer_current(&self) -> i32 {
        self.state.props.borrow().viewer_current.clone()
    }
    pub fn set_theme(&self, value: ThemeColors) {
        self.state.props.borrow_mut().theme = value;
        self.changed();
    }
    pub fn get_theme(&self) -> ThemeColors {
        self.state.props.borrow().theme.clone()
    }
    pub fn set_system_scheme(&self, value: ColorScheme) {
        self.state.props.borrow_mut().system_scheme = value;
        self.changed();
    }
    pub fn get_system_scheme(&self) -> ColorScheme {
        self.state.props.borrow().system_scheme.clone()
    }
    pub fn set_system_scheme_saved(&self, value: bool) {
        self.state.props.borrow_mut().system_scheme_saved = value;
        self.changed();
    }
    pub fn get_system_scheme_saved(&self) -> bool {
        self.state.props.borrow().system_scheme_saved.clone()
    }
    pub fn set_log_font_family(&self, value: SharedString) {
        self.state.props.borrow_mut().log_font_family = value;
        self.changed();
    }
    pub fn get_log_font_family(&self) -> SharedString {
        self.state.props.borrow().log_font_family.clone()
    }
    pub fn set_log_font_size(&self, value: f32) {
        self.state.props.borrow_mut().log_font_size = value;
        self.changed();
    }
    pub fn get_log_font_size(&self) -> f32 {
        self.state.props.borrow().log_font_size.clone()
    }
    pub fn set_palette_open(&self, value: bool) {
        self.state.props.borrow_mut().palette_open = value;
        self.changed();
    }
    pub fn get_palette_open(&self) -> bool {
        self.state.props.borrow().palette_open.clone()
    }
    pub fn set_palette_rows(&self, value: ModelRc<PaletteRow>) {
        self.state.props.borrow_mut().palette_rows = value;
        self.changed();
    }
    pub fn get_palette_rows(&self) -> ModelRc<PaletteRow> {
        self.state.props.borrow().palette_rows.clone()
    }
    pub fn set_palette_query(&self, value: SharedString) {
        self.state.props.borrow_mut().palette_query = value;
        self.changed();
    }
    pub fn get_palette_query(&self) -> SharedString {
        self.state.props.borrow().palette_query.clone()
    }
    pub fn set_palette_current(&self, value: i32) {
        self.state.props.borrow_mut().palette_current = value;
        self.changed();
    }
    pub fn get_palette_current(&self) -> i32 {
        self.state.props.borrow().palette_current.clone()
    }
    pub fn set_rt_open(&self, value: bool) {
        self.state.props.borrow_mut().rt_open = value;
        self.changed();
    }
    pub fn get_rt_open(&self) -> bool {
        self.state.props.borrow().rt_open.clone()
    }
    pub fn set_rt_running(&self, value: bool) {
        self.state.props.borrow_mut().rt_running = value;
        self.changed();
    }
    pub fn get_rt_running(&self) -> bool {
        self.state.props.borrow().rt_running.clone()
    }
    pub fn set_rt_scope(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_scope = value;
        self.changed();
    }
    pub fn get_rt_scope(&self) -> SharedString {
        self.state.props.borrow().rt_scope.clone()
    }
    pub fn set_rt_routes(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().rt_routes = value;
        self.changed();
    }
    pub fn get_rt_routes(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().rt_routes.clone()
    }
    pub fn set_rt_route_index(&self, value: i32) {
        self.state.props.borrow_mut().rt_route_index = value;
        self.changed();
    }
    pub fn get_rt_route_index(&self) -> i32 {
        self.state.props.borrow().rt_route_index.clone()
    }
    pub fn set_rt_process(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_process = value;
        self.changed();
    }
    pub fn get_rt_process(&self) -> SharedString {
        self.state.props.borrow().rt_process.clone()
    }
    pub fn set_rt_domain(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_domain = value;
        self.changed();
    }
    pub fn get_rt_domain(&self) -> SharedString {
        self.state.props.borrow().rt_domain.clone()
    }
    pub fn set_rt_ip(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_ip = value;
        self.changed();
    }
    pub fn get_rt_ip(&self) -> SharedString {
        self.state.props.borrow().rt_ip.clone()
    }
    pub fn set_rt_port(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_port = value;
        self.changed();
    }
    pub fn get_rt_port(&self) -> SharedString {
        self.state.props.borrow().rt_port.clone()
    }
    pub fn set_rt_network(&self, value: i32) {
        self.state.props.borrow_mut().rt_network = value;
        self.changed();
    }
    pub fn get_rt_network(&self) -> i32 {
        self.state.props.borrow().rt_network.clone()
    }
    pub fn set_rt_protocol(&self, value: i32) {
        self.state.props.borrow_mut().rt_protocol = value;
        self.changed();
    }
    pub fn get_rt_protocol(&self) -> i32 {
        self.state.props.borrow().rt_protocol.clone()
    }
    pub fn set_rt_busy(&self, value: bool) {
        self.state.props.borrow_mut().rt_busy = value;
        self.changed();
    }
    pub fn get_rt_busy(&self) -> bool {
        self.state.props.borrow().rt_busy.clone()
    }
    pub fn set_rt_headline(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_headline = value;
        self.changed();
    }
    pub fn get_rt_headline(&self) -> SharedString {
        self.state.props.borrow().rt_headline.clone()
    }
    pub fn set_rt_summary(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_summary = value;
        self.changed();
    }
    pub fn get_rt_summary(&self) -> SharedString {
        self.state.props.borrow().rt_summary.clone()
    }
    pub fn set_rt_skipped(&self, value: SharedString) {
        self.state.props.borrow_mut().rt_skipped = value;
        self.changed();
    }
    pub fn get_rt_skipped(&self) -> SharedString {
        self.state.props.borrow().rt_skipped.clone()
    }
    pub fn set_rt_steps(&self, value: ModelRc<ModelRc<StandardListViewItem>>) {
        self.state.props.borrow_mut().rt_steps = value;
        self.changed();
    }
    pub fn get_rt_steps(&self) -> ModelRc<ModelRc<StandardListViewItem>> {
        self.state.props.borrow().rt_steps.clone()
    }
    pub fn set_as_open(&self, value: bool) {
        self.state.props.borrow_mut().as_open = value;
        self.changed();
    }
    pub fn get_as_open(&self) -> bool {
        self.state.props.borrow().as_open.clone()
    }
    pub fn set_as_view(&self, value: AsView) {
        self.state.props.borrow_mut().as_view = value;
        self.changed();
    }
    pub fn get_as_view(&self) -> AsView {
        self.state.props.borrow().as_view.clone()
    }
    pub fn set_as_row(&self, value: i32) {
        self.state.props.borrow_mut().as_row = value;
        self.changed();
    }
    pub fn get_as_row(&self) -> i32 {
        self.state.props.borrow().as_row.clone()
    }
    pub fn set_as_only_problems(&self, value: bool) {
        self.state.props.borrow_mut().as_only_problems = value;
        self.changed();
    }
    pub fn get_as_only_problems(&self) -> bool {
        self.state.props.borrow().as_only_problems.clone()
    }
    pub fn set_stats_open(&self, value: bool) {
        self.state.props.borrow_mut().stats_open = value;
        self.changed();
    }
    pub fn get_stats_open(&self) -> bool {
        self.state.props.borrow().stats_open.clone()
    }
    pub fn set_stats_period(&self, value: i32) {
        self.state.props.borrow_mut().stats_period = value;
        self.changed();
    }
    pub fn get_stats_period(&self) -> i32 {
        self.state.props.borrow().stats_period.clone()
    }
    pub fn set_stats_profiles(&self, value: ModelRc<ModelRc<StandardListViewItem>>) {
        self.state.props.borrow_mut().stats_profiles = value;
        self.changed();
    }
    pub fn get_stats_profiles(&self) -> ModelRc<ModelRc<StandardListViewItem>> {
        self.state.props.borrow().stats_profiles.clone()
    }
    pub fn set_stats_apps(&self, value: ModelRc<ModelRc<StandardListViewItem>>) {
        self.state.props.borrow_mut().stats_apps = value;
        self.changed();
    }
    pub fn get_stats_apps(&self) -> ModelRc<ModelRc<StandardListViewItem>> {
        self.state.props.borrow().stats_apps.clone()
    }
    pub fn set_stats_note(&self, value: SharedString) {
        self.state.props.borrow_mut().stats_note = value;
        self.changed();
    }
    pub fn get_stats_note(&self) -> SharedString {
        self.state.props.borrow().stats_note.clone()
    }
    pub fn set_stats_bars(&self, value: ModelRc<TrafficBar>) {
        self.state.props.borrow_mut().stats_bars = value;
        self.changed();
    }
    pub fn get_stats_bars(&self) -> ModelRc<TrafficBar> {
        self.state.props.borrow().stats_bars.clone()
    }
    pub fn set_stats_grid(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().stats_grid = value;
        self.changed();
    }
    pub fn get_stats_grid(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().stats_grid.clone()
    }
    pub fn set_stats_summary(&self, value: SharedString) {
        self.state.props.borrow_mut().stats_summary = value;
        self.changed();
    }
    pub fn get_stats_summary(&self) -> SharedString {
        self.state.props.borrow().stats_summary.clone()
    }
    pub fn set_stats_tab(&self, value: i32) {
        self.state.props.borrow_mut().stats_tab = value;
        self.changed();
    }
    pub fn get_stats_tab(&self) -> i32 {
        self.state.props.borrow().stats_tab.clone()
    }
    pub fn set_otp_open(&self, value: bool) {
        self.state.props.borrow_mut().otp_open = value;
        self.changed();
    }
    pub fn get_otp_open(&self) -> bool {
        self.state.props.borrow().otp_open.clone()
    }
    pub fn set_otp_rows(&self, value: ModelRc<OtpRow>) {
        self.state.props.borrow_mut().otp_rows = value;
        self.changed();
    }
    pub fn get_otp_rows(&self) -> ModelRc<OtpRow> {
        self.state.props.borrow().otp_rows.clone()
    }
    pub fn set_otp_codes_open(&self, value: bool) {
        self.state.props.borrow_mut().otp_codes_open = value;
        self.changed();
    }
    pub fn get_otp_codes_open(&self) -> bool {
        self.state.props.borrow().otp_codes_open.clone()
    }
    pub fn set_otp_codes_query(&self, value: SharedString) {
        self.state.props.borrow_mut().otp_codes_query = value;
        self.changed();
    }
    pub fn get_otp_codes_query(&self) -> SharedString {
        self.state.props.borrow().otp_codes_query.clone()
    }
    pub fn set_otp_codes_rows(&self, value: ModelRc<OtpRow>) {
        self.state.props.borrow_mut().otp_codes_rows = value;
        self.changed();
    }
    pub fn get_otp_codes_rows(&self) -> ModelRc<OtpRow> {
        self.state.props.borrow().otp_codes_rows.clone()
    }
    pub fn set_otp_codes_empty(&self, value: SharedString) {
        self.state.props.borrow_mut().otp_codes_empty = value;
        self.changed();
    }
    pub fn get_otp_codes_empty(&self) -> SharedString {
        self.state.props.borrow().otp_codes_empty.clone()
    }
    pub fn set_otp_codes_note(&self, value: SharedString) {
        self.state.props.borrow_mut().otp_codes_note = value;
        self.changed();
    }
    pub fn get_otp_codes_note(&self) -> SharedString {
        self.state.props.borrow().otp_codes_note.clone()
    }
    pub fn set_otp_editing(&self, value: bool) {
        self.state.props.borrow_mut().otp_editing = value;
        self.changed();
    }
    pub fn get_otp_editing(&self) -> bool {
        self.state.props.borrow().otp_editing.clone()
    }
    pub fn set_otp_form(&self, value: OtpForm) {
        self.state.props.borrow_mut().otp_form = value;
        self.changed();
    }
    pub fn get_otp_form(&self) -> OtpForm {
        self.state.props.borrow().otp_form.clone()
    }
    pub fn set_otp_drop_row(&self, value: i32) {
        self.state.props.borrow_mut().otp_drop_row = value;
        self.changed();
    }
    pub fn get_otp_drop_row(&self) -> i32 {
        self.state.props.borrow().otp_drop_row.clone()
    }
    pub fn set_otp_import_mode(&self, value: SharedString) {
        self.state.props.borrow_mut().otp_import_mode = value;
        self.changed();
    }
    pub fn get_otp_import_mode(&self) -> SharedString {
        self.state.props.borrow().otp_import_mode.clone()
    }
    pub fn set_otp_import_text(&self, value: SharedString) {
        self.state.props.borrow_mut().otp_import_text = value;
        self.changed();
    }
    pub fn get_otp_import_text(&self) -> SharedString {
        self.state.props.borrow().otp_import_text.clone()
    }
    pub fn set_vpn_auth(&self, value: VpnAuthView) {
        self.state.props.borrow_mut().vpn_auth = value;
        self.changed();
    }
    pub fn get_vpn_auth(&self) -> VpnAuthView {
        self.state.props.borrow().vpn_auth.clone()
    }
    pub fn set_vpn_auth_fields(&self, value: ModelRc<VpnAuthField>) {
        self.state.props.borrow_mut().vpn_auth_fields = value;
        self.changed();
    }
    pub fn get_vpn_auth_fields(&self) -> ModelRc<VpnAuthField> {
        self.state.props.borrow().vpn_auth_fields.clone()
    }
    pub fn set_backup_open(&self, value: bool) {
        self.state.props.borrow_mut().backup_open = value;
        self.changed();
    }
    pub fn get_backup_open(&self) -> bool {
        self.state.props.borrow().backup_open.clone()
    }
    pub fn set_backup_create_parts(&self, value: BackupParts) {
        self.state.props.borrow_mut().backup_create_parts = value;
        self.changed();
    }
    pub fn get_backup_create_parts(&self) -> BackupParts {
        self.state.props.borrow().backup_create_parts.clone()
    }
    pub fn set_backup_create_path(&self, value: SharedString) {
        self.state.props.borrow_mut().backup_create_path = value;
        self.changed();
    }
    pub fn get_backup_create_path(&self) -> SharedString {
        self.state.props.borrow().backup_create_path.clone()
    }
    pub fn set_backup_restore_path(&self, value: SharedString) {
        self.state.props.borrow_mut().backup_restore_path = value;
        self.changed();
    }
    pub fn get_backup_restore_path(&self) -> SharedString {
        self.state.props.borrow().backup_restore_path.clone()
    }
    pub fn set_backup_restore_ready(&self, value: bool) {
        self.state.props.borrow_mut().backup_restore_ready = value;
        self.changed();
    }
    pub fn get_backup_restore_ready(&self) -> bool {
        self.state.props.borrow().backup_restore_ready.clone()
    }
    pub fn set_backup_restore_header(&self, value: SharedString) {
        self.state.props.borrow_mut().backup_restore_header = value;
        self.changed();
    }
    pub fn get_backup_restore_header(&self) -> SharedString {
        self.state.props.borrow().backup_restore_header.clone()
    }
    pub fn set_backup_restore_available(&self, value: BackupParts) {
        self.state.props.borrow_mut().backup_restore_available = value;
        self.changed();
    }
    pub fn get_backup_restore_available(&self) -> BackupParts {
        self.state.props.borrow().backup_restore_available.clone()
    }
    pub fn set_backup_restore_parts(&self, value: BackupParts) {
        self.state.props.borrow_mut().backup_restore_parts = value;
        self.changed();
    }
    pub fn get_backup_restore_parts(&self) -> BackupParts {
        self.state.props.borrow().backup_restore_parts.clone()
    }
    pub fn set_webdav_page(&self, value: SharedString) {
        self.state.props.borrow_mut().webdav_page = value;
        self.changed();
    }
    pub fn get_webdav_page(&self) -> SharedString {
        self.state.props.borrow().webdav_page.clone()
    }
    pub fn set_webdav_busy(&self, value: SharedString) {
        self.state.props.borrow_mut().webdav_busy = value;
        self.changed();
    }
    pub fn get_webdav_busy(&self) -> SharedString {
        self.state.props.borrow().webdav_busy.clone()
    }
    pub fn set_webdav_testing(&self, value: bool) {
        self.state.props.borrow_mut().webdav_testing = value;
        self.changed();
    }
    pub fn get_webdav_testing(&self) -> bool {
        self.state.props.borrow().webdav_testing.clone()
    }
    pub fn set_webdav_form(&self, value: WebDavForm) {
        self.state.props.borrow_mut().webdav_form = value;
        self.changed();
    }
    pub fn get_webdav_form(&self) -> WebDavForm {
        self.state.props.borrow().webdav_form.clone()
    }
    pub fn set_webdav_rows(&self, value: ModelRc<ModelRc<StandardListViewItem>>) {
        self.state.props.borrow_mut().webdav_rows = value;
        self.changed();
    }
    pub fn get_webdav_rows(&self) -> ModelRc<ModelRc<StandardListViewItem>> {
        self.state.props.borrow().webdav_rows.clone()
    }
    pub fn set_webdav_note(&self, value: SharedString) {
        self.state.props.borrow_mut().webdav_note = value;
        self.changed();
    }
    pub fn get_webdav_note(&self) -> SharedString {
        self.state.props.borrow().webdav_note.clone()
    }
    pub fn set_webdav_current(&self, value: i32) {
        self.state.props.borrow_mut().webdav_current = value;
        self.changed();
    }
    pub fn get_webdav_current(&self) -> i32 {
        self.state.props.borrow().webdav_current.clone()
    }
    pub fn set_current_pinned(&self, value: bool) {
        self.state.props.borrow_mut().current_pinned = value;
        self.changed();
    }
    pub fn get_current_pinned(&self) -> bool {
        self.state.props.borrow().current_pinned.clone()
    }
    pub fn set_group_sorted(&self, value: bool) {
        self.state.props.borrow_mut().group_sorted = value;
        self.changed();
    }
    pub fn get_group_sorted(&self) -> bool {
        self.state.props.borrow().group_sorted.clone()
    }
    pub fn set_filter_open(&self, value: bool) {
        self.state.props.borrow_mut().filter_open = value;
        self.changed();
    }
    pub fn get_filter_open(&self) -> bool {
        self.state.props.borrow().filter_open.clone()
    }
    pub fn set_filter_type(&self, value: SharedString) {
        self.state.props.borrow_mut().filter_type = value;
        self.changed();
    }
    pub fn get_filter_type(&self) -> SharedString {
        self.state.props.borrow().filter_type.clone()
    }
    pub fn set_filter_address(&self, value: SharedString) {
        self.state.props.borrow_mut().filter_address = value;
        self.changed();
    }
    pub fn get_filter_address(&self) -> SharedString {
        self.state.props.borrow().filter_address.clone()
    }
    pub fn set_filter_name(&self, value: SharedString) {
        self.state.props.borrow_mut().filter_name = value;
        self.changed();
    }
    pub fn get_filter_name(&self) -> SharedString {
        self.state.props.borrow().filter_name.clone()
    }
    pub fn set_filter_test(&self, value: SharedString) {
        self.state.props.borrow_mut().filter_test = value;
        self.changed();
    }
    pub fn get_filter_test(&self) -> SharedString {
        self.state.props.borrow().filter_test.clone()
    }
    pub fn set_stat_rows(&self, value: ModelRc<StatRow>) {
        self.state.props.borrow_mut().stat_rows = value;
        self.changed();
    }
    pub fn get_stat_rows(&self) -> ModelRc<StatRow> {
        self.state.props.borrow().stat_rows.clone()
    }
    pub fn set_stat_services(&self, value: StatServices) {
        self.state.props.borrow_mut().stat_services = value;
        self.changed();
    }
    pub fn get_stat_services(&self) -> StatServices {
        self.state.props.borrow().stat_services.clone()
    }
    pub fn set_stat_cpu(&self, value: Spark) {
        self.state.props.borrow_mut().stat_cpu = value;
        self.changed();
    }
    pub fn get_stat_cpu(&self) -> Spark {
        self.state.props.borrow().stat_cpu.clone()
    }
    pub fn set_stat_ram(&self, value: Spark) {
        self.state.props.borrow_mut().stat_ram = value;
        self.changed();
    }
    pub fn get_stat_ram(&self) -> Spark {
        self.state.props.borrow().stat_ram.clone()
    }
    pub fn set_stat_endpoints(&self, value: ModelRc<EndpointRow>) {
        self.state.props.borrow_mut().stat_endpoints = value;
        self.changed();
    }
    pub fn get_stat_endpoints(&self) -> ModelRc<EndpointRow> {
        self.state.props.borrow().stat_endpoints.clone()
    }
    pub fn set_stat_endpoint_selected(&self, value: SharedString) {
        self.state.props.borrow_mut().stat_endpoint_selected = value;
        self.changed();
    }
    pub fn get_stat_endpoint_selected(&self) -> SharedString {
        self.state.props.borrow().stat_endpoint_selected.clone()
    }
    pub fn set_stat_scroll(&self, value: f32) {
        self.state.props.borrow_mut().stat_scroll = value;
        self.changed();
    }
    pub fn get_stat_scroll(&self) -> f32 {
        self.state.props.borrow().stat_scroll.clone()
    }
    pub fn set_stat_spark_width(&self, value: f32) {
        self.state.props.borrow_mut().stat_spark_width = value;
        self.changed();
    }
    pub fn get_stat_spark_width(&self) -> f32 {
        self.state.props.borrow().stat_spark_width.clone()
    }
    pub fn set_stat_spark_height(&self, value: f32) {
        self.state.props.borrow_mut().stat_spark_height = value;
        self.changed();
    }
    pub fn get_stat_spark_height(&self) -> f32 {
        self.state.props.borrow().stat_spark_height.clone()
    }
    pub fn set_pp_title(&self, value: SharedString) {
        self.state.props.borrow_mut().pp_title = value;
        self.changed();
    }
    pub fn get_pp_title(&self) -> SharedString {
        self.state.props.borrow().pp_title.clone()
    }
    pub fn set_pp_rows(&self, value: ModelRc<PickerRow>) {
        self.state.props.borrow_mut().pp_rows = value;
        self.changed();
    }
    pub fn get_pp_rows(&self) -> ModelRc<PickerRow> {
        self.state.props.borrow().pp_rows.clone()
    }
    pub fn set_pp_status(&self, value: SharedString) {
        self.state.props.borrow_mut().pp_status = value;
        self.changed();
    }
    pub fn get_pp_status(&self) -> SharedString {
        self.state.props.borrow().pp_status.clone()
    }
    pub fn set_pp_summary(&self, value: SharedString) {
        self.state.props.borrow_mut().pp_summary = value;
        self.changed();
    }
    pub fn get_pp_summary(&self) -> SharedString {
        self.state.props.borrow().pp_summary.clone()
    }
    pub fn set_pp_ok_text(&self, value: SharedString) {
        self.state.props.borrow_mut().pp_ok_text = value;
        self.changed();
    }
    pub fn get_pp_ok_text(&self) -> SharedString {
        self.state.props.borrow().pp_ok_text.clone()
    }
    pub fn set_pp_ok_enabled(&self, value: bool) {
        self.state.props.borrow_mut().pp_ok_enabled = value;
        self.changed();
    }
    pub fn get_pp_ok_enabled(&self) -> bool {
        self.state.props.borrow().pp_ok_enabled.clone()
    }
    pub fn set_pp_loading(&self, value: bool) {
        self.state.props.borrow_mut().pp_loading = value;
        self.changed();
    }
    pub fn get_pp_loading(&self) -> bool {
        self.state.props.borrow().pp_loading.clone()
    }
    pub fn set_pp_search(&self, value: SharedString) {
        self.state.props.borrow_mut().pp_search = value;
        self.changed();
    }
    pub fn get_pp_search(&self) -> SharedString {
        self.state.props.borrow().pp_search.clone()
    }
    pub fn set_pp_scope(&self, value: i32) {
        self.state.props.borrow_mut().pp_scope = value;
        self.changed();
    }
    pub fn get_pp_scope(&self) -> i32 {
        self.state.props.borrow().pp_scope.clone()
    }
    pub fn set_pp_typed(&self, value: SharedString) {
        self.state.props.borrow_mut().pp_typed = value;
        self.changed();
    }
    pub fn get_pp_typed(&self) -> SharedString {
        self.state.props.borrow().pp_typed.clone()
    }
    pub fn set_ed_title(&self, value: SharedString) {
        self.state.props.borrow_mut().ed_title = value;
        self.changed();
    }
    pub fn get_ed_title(&self) -> SharedString {
        self.state.props.borrow().ed_title.clone()
    }
    pub fn set_ed_rows(&self, value: ModelRc<EndpointDetailRow>) {
        self.state.props.borrow_mut().ed_rows = value;
        self.changed();
    }
    pub fn get_ed_rows(&self) -> ModelRc<EndpointDetailRow> {
        self.state.props.borrow().ed_rows.clone()
    }
    pub fn set_graph_lines(&self, value: ModelRc<ChartLine>) {
        self.state.props.borrow_mut().graph_lines = value;
        self.changed();
    }
    pub fn get_graph_lines(&self) -> ModelRc<ChartLine> {
        self.state.props.borrow().graph_lines.clone()
    }
    pub fn set_graph_hover(&self, value: ChartHover) {
        self.state.props.borrow_mut().graph_hover = value;
        self.changed();
    }
    pub fn get_graph_hover(&self) -> ChartHover {
        self.state.props.borrow().graph_hover.clone()
    }
    pub fn set_graph_grid(&self, value: ModelRc<GraphLine>) {
        self.state.props.borrow_mut().graph_grid = value;
        self.changed();
    }
    pub fn get_graph_grid(&self) -> ModelRc<GraphLine> {
        self.state.props.borrow().graph_grid.clone()
    }
    pub fn set_graph_legend(&self, value: ModelRc<GraphLegendRow>) {
        self.state.props.borrow_mut().graph_legend = value;
        self.changed();
    }
    pub fn get_graph_legend(&self) -> ModelRc<GraphLegendRow> {
        self.state.props.borrow().graph_legend.clone()
    }
    pub fn set_graph_columns_on(&self, value: ModelRc<bool>) {
        self.state.props.borrow_mut().graph_columns_on = value;
        self.changed();
    }
    pub fn get_graph_columns_on(&self) -> ModelRc<bool> {
        self.state.props.borrow().graph_columns_on.clone()
    }
    pub fn set_graph_empty(&self, value: bool) {
        self.state.props.borrow_mut().graph_empty = value;
        self.changed();
    }
    pub fn get_graph_empty(&self) -> bool {
        self.state.props.borrow().graph_empty.clone()
    }
    pub fn set_graph_all_hidden(&self, value: bool) {
        self.state.props.borrow_mut().graph_all_hidden = value;
        self.changed();
    }
    pub fn get_graph_all_hidden(&self) -> bool {
        self.state.props.borrow().graph_all_hidden.clone()
    }
    pub fn set_graph_smooth(&self, value: bool) {
        self.state.props.borrow_mut().graph_smooth = value;
        self.changed();
    }
    pub fn get_graph_smooth(&self) -> bool {
        self.state.props.borrow().graph_smooth.clone()
    }
    pub fn set_graph_extras(&self, value: bool) {
        self.state.props.borrow_mut().graph_extras = value;
        self.changed();
    }
    pub fn get_graph_extras(&self) -> bool {
        self.state.props.borrow().graph_extras.clone()
    }
    pub fn set_graph_stats_action(&self, value: bool) {
        self.state.props.borrow_mut().graph_stats_action = value;
        self.changed();
    }
    pub fn get_graph_stats_action(&self) -> bool {
        self.state.props.borrow().graph_stats_action.clone()
    }
    pub fn set_graph_range(&self, value: i32) {
        self.state.props.borrow_mut().graph_range = value;
        self.changed();
    }
    pub fn get_graph_range(&self) -> i32 {
        self.state.props.borrow().graph_range.clone()
    }
    pub fn set_graph_plot_width(&self, value: f32) {
        self.state.props.borrow_mut().graph_plot_width = value;
        self.changed();
    }
    pub fn get_graph_plot_width(&self) -> f32 {
        self.state.props.borrow().graph_plot_width.clone()
    }
    pub fn set_graph_plot_height(&self, value: f32) {
        self.state.props.borrow_mut().graph_plot_height = value;
        self.changed();
    }
    pub fn get_graph_plot_height(&self) -> f32 {
        self.state.props.borrow().graph_plot_height.clone()
    }
    pub fn set_editor_title(&self, value: SharedString) {
        self.state.props.borrow_mut().editor_title = value;
        self.changed();
    }
    pub fn get_editor_title(&self) -> SharedString {
        self.state.props.borrow().editor_title.clone()
    }
    pub fn set_form_title(&self, value: SharedString) {
        self.state.props.borrow_mut().form_title = value;
        self.changed();
    }
    pub fn get_form_title(&self) -> SharedString {
        self.state.props.borrow().form_title.clone()
    }
    pub fn set_chain_open(&self, value: bool) {
        self.state.props.borrow_mut().chain_open = value;
        self.changed();
    }
    pub fn get_chain_open(&self) -> bool {
        self.state.props.borrow().chain_open.clone()
    }
    pub fn set_chain_view(&self, value: ChainView) {
        self.state.props.borrow_mut().chain_view = value;
        self.changed();
    }
    pub fn get_chain_view(&self) -> ChainView {
        self.state.props.borrow().chain_view.clone()
    }
    pub fn set_route_editor_open(&self, value: bool) {
        self.state.props.borrow_mut().route_editor_open = value;
        self.changed();
    }
    pub fn get_route_editor_open(&self) -> bool {
        self.state.props.borrow().route_editor_open.clone()
    }
    pub fn set_route_editor_view(&self, value: RouteEditorView) {
        self.state.props.borrow_mut().route_editor_view = value;
        self.changed();
    }
    pub fn get_route_editor_view(&self) -> RouteEditorView {
        self.state.props.borrow().route_editor_view.clone()
    }
    pub fn set_form_sections(&self, value: ModelRc<ProfileFormSection>) {
        self.state.props.borrow_mut().form_sections = value;
        self.changed();
    }
    pub fn get_form_sections(&self) -> ModelRc<ProfileFormSection> {
        self.state.props.borrow().form_sections.clone()
    }
    pub fn set_form_error(&self, value: SharedString) {
        self.state.props.borrow_mut().form_error = value;
        self.changed();
    }
    pub fn get_form_error(&self) -> SharedString {
        self.state.props.borrow().form_error.clone()
    }
    pub fn set_form_scroll(&self, value: f32) {
        self.state.props.borrow_mut().form_scroll = value;
        self.changed();
    }
    pub fn get_form_scroll(&self) -> f32 {
        self.state.props.borrow().form_scroll.clone()
    }
    pub fn set_editor_modes(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().editor_modes = value;
        self.changed();
    }
    pub fn get_editor_modes(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().editor_modes.clone()
    }
    pub fn set_editor_mode(&self, value: i32) {
        self.state.props.borrow_mut().editor_mode = value;
        self.changed();
    }
    pub fn get_editor_mode(&self) -> i32 {
        self.state.props.borrow().editor_mode.clone()
    }
    pub fn set_editor_text(&self, value: SharedString) {
        self.state.props.borrow_mut().editor_text = value;
        self.changed();
    }
    pub fn get_editor_text(&self) -> SharedString {
        self.state.props.borrow().editor_text.clone()
    }
    pub fn set_editor_error(&self, value: SharedString) {
        self.state.props.borrow_mut().editor_error = value;
        self.changed();
    }
    pub fn get_editor_error(&self) -> SharedString {
        self.state.props.borrow().editor_error.clone()
    }
    pub fn set_editor_otp_entries(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().editor_otp_entries = value;
        self.changed();
    }
    pub fn get_editor_otp_entries(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().editor_otp_entries.clone()
    }
    pub fn set_editor_otp_index(&self, value: i32) {
        self.state.props.borrow_mut().editor_otp_index = value;
        self.changed();
    }
    pub fn get_editor_otp_index(&self) -> i32 {
        self.state.props.borrow().editor_otp_index.clone()
    }
    pub fn set_je_title(&self, value: SharedString) {
        self.state.props.borrow_mut().je_title = value;
        self.changed();
    }
    pub fn get_je_title(&self) -> SharedString {
        self.state.props.borrow().je_title.clone()
    }
    pub fn set_je_text(&self, value: SharedString) {
        self.state.props.borrow_mut().je_text = value;
        self.changed();
    }
    pub fn get_je_text(&self) -> SharedString {
        self.state.props.borrow().je_text.clone()
    }
    pub fn set_je_view(&self, value: JsonPaneView) {
        self.state.props.borrow_mut().je_view = value;
        self.changed();
    }
    pub fn get_je_view(&self) -> JsonPaneView {
        self.state.props.borrow().je_view.clone()
    }
    pub fn set_adblock(&self, value: bool) {
        self.state.props.borrow_mut().adblock = value;
        self.changed();
    }
    pub fn get_adblock(&self) -> bool {
        self.state.props.borrow().adblock.clone()
    }
    pub fn set_exit_warp(&self, value: bool) {
        self.state.props.borrow_mut().exit_warp = value;
        self.changed();
    }
    pub fn get_exit_warp(&self) -> bool {
        self.state.props.borrow().exit_warp.clone()
    }
    pub fn set_routes_open(&self, value: bool) {
        self.state.props.borrow_mut().routes_open = value;
        self.changed();
    }
    pub fn get_routes_open(&self) -> bool {
        self.state.props.borrow().routes_open.clone()
    }
    pub fn set_route_rows(&self, value: ModelRc<RouteRow>) {
        self.state.props.borrow_mut().route_rows = value;
        self.changed();
    }
    pub fn get_route_rows(&self) -> ModelRc<RouteRow> {
        self.state.props.borrow().route_rows.clone()
    }
    pub fn set_routes_selected(&self, value: i32) {
        self.state.props.borrow_mut().routes_selected = value;
        self.changed();
    }
    pub fn get_routes_selected(&self) -> i32 {
        self.state.props.borrow().routes_selected.clone()
    }
    pub fn set_routes_update_text(&self, value: SharedString) {
        self.state.props.borrow_mut().routes_update_text = value;
        self.changed();
    }
    pub fn get_routes_update_text(&self) -> SharedString {
        self.state.props.borrow().routes_update_text.clone()
    }
    pub fn set_manage_groups_open(&self, value: bool) {
        self.state.props.borrow_mut().manage_groups_open = value;
        self.changed();
    }
    pub fn get_manage_groups_open(&self) -> bool {
        self.state.props.borrow().manage_groups_open.clone()
    }
    pub fn set_managed_groups(&self, value: ModelRc<ManagedGroup>) {
        self.state.props.borrow_mut().managed_groups = value;
        self.changed();
    }
    pub fn get_managed_groups(&self) -> ModelRc<ManagedGroup> {
        self.state.props.borrow().managed_groups.clone()
    }
    pub fn set_confirm_text(&self, value: SharedString) {
        self.state.props.borrow_mut().confirm_text = value;
        self.changed();
    }
    pub fn get_confirm_text(&self) -> SharedString {
        self.state.props.borrow().confirm_text.clone()
    }
    pub fn set_confirm_action(&self, value: SharedString) {
        self.state.props.borrow_mut().confirm_action = value;
        self.changed();
    }
    pub fn get_confirm_action(&self) -> SharedString {
        self.state.props.borrow().confirm_action.clone()
    }
    pub fn set_confirm_check(&self, value: SharedString) {
        self.state.props.borrow_mut().confirm_check = value;
        self.changed();
    }
    pub fn get_confirm_check(&self) -> SharedString {
        self.state.props.borrow().confirm_check.clone()
    }
    pub fn set_confirm_checked(&self, value: bool) {
        self.state.props.borrow_mut().confirm_checked = value;
        self.changed();
    }
    pub fn get_confirm_checked(&self) -> bool {
        self.state.props.borrow().confirm_checked.clone()
    }
    pub fn set_settings_title(&self, value: SharedString) {
        self.state.props.borrow_mut().settings_title = value;
        self.changed();
    }
    pub fn get_settings_title(&self) -> SharedString {
        self.state.props.borrow().settings_title.clone()
    }
    pub fn set_settings_tabs(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().settings_tabs = value;
        self.changed();
    }
    pub fn get_settings_tabs(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().settings_tabs.clone()
    }
    pub fn set_settings_tab(&self, value: i32) {
        self.state.props.borrow_mut().settings_tab = value;
        self.changed();
    }
    pub fn get_settings_tab(&self) -> i32 {
        self.state.props.borrow().settings_tab.clone()
    }
    pub fn set_settings_rows(&self, value: ModelRc<SettingRow>) {
        self.state.props.borrow_mut().settings_rows = value;
        self.changed();
    }
    pub fn get_settings_rows(&self) -> ModelRc<SettingRow> {
        self.state.props.borrow().settings_rows.clone()
    }
    pub fn set_data_lines(&self, value: ModelRc<DataLine>) {
        self.state.props.borrow_mut().data_lines = value;
        self.changed();
    }
    pub fn get_data_lines(&self) -> ModelRc<DataLine> {
        self.state.props.borrow().data_lines.clone()
    }
    pub fn set_data_tip(&self, value: SharedString) {
        self.state.props.borrow_mut().data_tip = value;
        self.changed();
    }
    pub fn get_data_tip(&self) -> SharedString {
        self.state.props.borrow().data_tip.clone()
    }
    pub fn set_as_available(&self, value: bool) {
        self.state.props.borrow_mut().as_available = value;
        self.changed();
    }
    pub fn get_as_available(&self) -> bool {
        self.state.props.borrow().as_available.clone()
    }
    pub fn set_ipl_open(&self, value: bool) {
        self.state.props.borrow_mut().ipl_open = value;
        self.changed();
    }
    pub fn get_ipl_open(&self) -> bool {
        self.state.props.borrow().ipl_open.clone()
    }
    pub fn set_ipl_rows(&self, value: ModelRc<IpListRow>) {
        self.state.props.borrow_mut().ipl_rows = value;
        self.changed();
    }
    pub fn get_ipl_rows(&self) -> ModelRc<IpListRow> {
        self.state.props.borrow().ipl_rows.clone()
    }
    pub fn set_ipl_current(&self, value: i32) {
        self.state.props.borrow_mut().ipl_current = value;
        self.changed();
    }
    pub fn get_ipl_current(&self) -> i32 {
        self.state.props.borrow().ipl_current.clone()
    }
    pub fn set_ipl_importing(&self, value: bool) {
        self.state.props.borrow_mut().ipl_importing = value;
        self.changed();
    }
    pub fn get_ipl_importing(&self) -> bool {
        self.state.props.borrow().ipl_importing.clone()
    }
    pub fn set_ipl_drop_row(&self, value: i32) {
        self.state.props.borrow_mut().ipl_drop_row = value;
        self.changed();
    }
    pub fn get_ipl_drop_row(&self) -> i32 {
        self.state.props.borrow().ipl_drop_row.clone()
    }
    pub fn set_ipe_open(&self, value: bool) {
        self.state.props.borrow_mut().ipe_open = value;
        self.changed();
    }
    pub fn get_ipe_open(&self) -> bool {
        self.state.props.borrow().ipe_open.clone()
    }
    pub fn set_ipe_view(&self, value: IpEditView) {
        self.state.props.borrow_mut().ipe_view = value;
        self.changed();
    }
    pub fn get_ipe_view(&self) -> IpEditView {
        self.state.props.borrow().ipe_view.clone()
    }
    pub fn set_ipe_name(&self, value: SharedString) {
        self.state.props.borrow_mut().ipe_name = value;
        self.changed();
    }
    pub fn get_ipe_name(&self) -> SharedString {
        self.state.props.borrow().ipe_name.clone()
    }
    pub fn set_ipe_kind(&self, value: i32) {
        self.state.props.borrow_mut().ipe_kind = value;
        self.changed();
    }
    pub fn get_ipe_kind(&self) -> i32 {
        self.state.props.borrow().ipe_kind.clone()
    }
    pub fn set_ipe_url(&self, value: SharedString) {
        self.state.props.borrow_mut().ipe_url = value;
        self.changed();
    }
    pub fn get_ipe_url(&self) -> SharedString {
        self.state.props.borrow().ipe_url.clone()
    }
    pub fn set_ipe_auto_update(&self, value: bool) {
        self.state.props.borrow_mut().ipe_auto_update = value;
        self.changed();
    }
    pub fn get_ipe_auto_update(&self) -> bool {
        self.state.props.borrow().ipe_auto_update.clone()
    }
    pub fn set_ipe_interval(&self, value: SharedString) {
        self.state.props.borrow_mut().ipe_interval = value;
        self.changed();
    }
    pub fn get_ipe_interval(&self) -> SharedString {
        self.state.props.borrow().ipe_interval.clone()
    }
    pub fn set_ipe_entries(&self, value: SharedString) {
        self.state.props.borrow_mut().ipe_entries = value;
        self.changed();
    }
    pub fn get_ipe_entries(&self) -> SharedString {
        self.state.props.borrow().ipe_entries.clone()
    }
    pub fn set_si_open(&self, value: bool) {
        self.state.props.borrow_mut().si_open = value;
        self.changed();
    }
    pub fn get_si_open(&self) -> bool {
        self.state.props.borrow().si_open.clone()
    }
    pub fn set_si_view(&self, value: ScanView) {
        self.state.props.borrow_mut().si_view = value;
        self.changed();
    }
    pub fn get_si_view(&self) -> ScanView {
        self.state.props.borrow().si_view.clone()
    }
    pub fn set_si_base_lists(&self, value: ModelRc<SharedString>) {
        self.state.props.borrow_mut().si_base_lists = value;
        self.changed();
    }
    pub fn get_si_base_lists(&self) -> ModelRc<SharedString> {
        self.state.props.borrow().si_base_lists.clone()
    }
    pub fn set_si_base_index(&self, value: i32) {
        self.state.props.borrow_mut().si_base_index = value;
        self.changed();
    }
    pub fn get_si_base_index(&self) -> i32 {
        self.state.props.borrow().si_base_index.clone()
    }
    pub fn set_si_stop_after(&self, value: SharedString) {
        self.state.props.borrow_mut().si_stop_after = value;
        self.changed();
    }
    pub fn get_si_stop_after(&self) -> SharedString {
        self.state.props.borrow().si_stop_after.clone()
    }
    pub fn set_si_concurrency(&self, value: SharedString) {
        self.state.props.borrow_mut().si_concurrency = value;
        self.changed();
    }
    pub fn get_si_concurrency(&self) -> SharedString {
        self.state.props.borrow().si_concurrency.clone()
    }
    pub fn set_si_rows(&self, value: ModelRc<ScanResultRow>) {
        self.state.props.borrow_mut().si_rows = value;
        self.changed();
    }
    pub fn get_si_rows(&self) -> ModelRc<ScanResultRow> {
        self.state.props.borrow().si_rows.clone()
    }
    pub fn set_sgp_kind(&self, value: SharedString) {
        self.state.props.borrow_mut().sgp_kind = value;
        self.changed();
    }
    pub fn get_sgp_kind(&self) -> SharedString {
        self.state.props.borrow().sgp_kind.clone()
    }
    pub fn set_sgp_title(&self, value: SharedString) {
        self.state.props.borrow_mut().sgp_title = value;
        self.changed();
    }
    pub fn get_sgp_title(&self) -> SharedString {
        self.state.props.borrow().sgp_title.clone()
    }
    pub fn set_sgp_label(&self, value: SharedString) {
        self.state.props.borrow_mut().sgp_label = value;
        self.changed();
    }
    pub fn get_sgp_label(&self) -> SharedString {
        self.state.props.borrow().sgp_label.clone()
    }
    pub fn set_sgp_multiline(&self, value: bool) {
        self.state.props.borrow_mut().sgp_multiline = value;
        self.changed();
    }
    pub fn get_sgp_multiline(&self) -> bool {
        self.state.props.borrow().sgp_multiline.clone()
    }
    pub fn set_sgp_text(&self, value: SharedString) {
        self.state.props.borrow_mut().sgp_text = value;
        self.changed();
    }
    pub fn get_sgp_text(&self) -> SharedString {
        self.state.props.borrow().sgp_text.clone()
    }
    pub fn set_scan_find_available(&self, value: bool) {
        self.state.props.borrow_mut().scan_find_available = value;
        self.changed();
    }
    pub fn get_scan_find_available(&self) -> bool {
        self.state.props.borrow().scan_find_available.clone()
    }
    pub fn set_message(&self, value: SharedString) {
        self.state.props.borrow_mut().message = value;
        self.changed();
    }
    pub fn get_message(&self) -> SharedString {
        self.state.props.borrow().message.clone()
    }
    pub fn set_choice_title(&self, value: SharedString) {
        self.state.props.borrow_mut().choice_title = value;
        self.changed();
    }
    pub fn get_choice_title(&self) -> SharedString {
        self.state.props.borrow().choice_title.clone()
    }
    pub fn set_choice_text(&self, value: SharedString) {
        self.state.props.borrow_mut().choice_text = value;
        self.changed();
    }
    pub fn get_choice_text(&self) -> SharedString {
        self.state.props.borrow().choice_text.clone()
    }
    pub fn set_choice_buttons(&self, value: ModelRc<ChoiceButton>) {
        self.state.props.borrow_mut().choice_buttons = value;
        self.changed();
    }
    pub fn get_choice_buttons(&self) -> ModelRc<ChoiceButton> {
        self.state.props.borrow().choice_buttons.clone()
    }
    pub fn on_log_action(&self, f: impl Fn(SharedString) + 'static) {
        self.state.callbacks.borrow_mut().log_action = Some(Box::new(f));
    }
    pub fn invoke_log_action(&self, a0: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.log_action.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_conn_action(&self, f: impl Fn(SharedString) + 'static) {
        self.state.callbacks.borrow_mut().conn_action = Some(Box::new(f));
    }
    pub fn invoke_conn_action(&self, a0: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.conn_action.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_scroll_profiles_to(&self, f: impl Fn(i32) + 'static) {
        self.state.callbacks.borrow_mut().scroll_profiles_to = Some(Box::new(f));
    }
    pub fn invoke_scroll_profiles_to(&self, a0: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.scroll_profiles_to.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_group_dialog_accepted(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().group_dialog_accepted = Some(Box::new(f));
    }
    pub fn invoke_group_dialog_accepted(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.group_dialog_accepted.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_group_dialog_button(&self, f: impl Fn(SharedString) + 'static) {
        self.state.callbacks.borrow_mut().group_dialog_button = Some(Box::new(f));
    }
    pub fn invoke_group_dialog_button(&self, a0: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.group_dialog_button.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_group_dialog_url_edited(&self, f: impl Fn(SharedString) + 'static) {
        self.state.callbacks.borrow_mut().group_dialog_url_edited = Some(Box::new(f));
    }
    pub fn invoke_group_dialog_url_edited(&self, a0: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.group_dialog_url_edited.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_qr_deep_toggled(&self, f: impl Fn(bool) + 'static) {
        self.state.callbacks.borrow_mut().qr_deep_toggled = Some(Box::new(f));
    }
    pub fn invoke_qr_deep_toggled(&self, a0: bool) {
        let cbs = self.state.callbacks.borrow();
        match cbs.qr_deep_toggled.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_viewer_copy(&self, f: impl Fn(SharedString) + 'static) {
        self.state.callbacks.borrow_mut().viewer_copy = Some(Box::new(f));
    }
    pub fn invoke_viewer_copy(&self, a0: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.viewer_copy.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_key_shortcut(
        &self,
        f: impl Fn(SharedString, bool, bool, bool, bool) -> bool + 'static,
    ) {
        self.state.callbacks.borrow_mut().key_shortcut = Some(Box::new(f));
    }
    pub fn invoke_key_shortcut(
        &self,
        a0: SharedString,
        a1: bool,
        a2: bool,
        a3: bool,
        a4: bool,
    ) -> bool {
        let cbs = self.state.callbacks.borrow();
        match cbs.key_shortcut.as_ref() {
            Some(f) => f(a0, a1, a2, a3, a4),
            None => Default::default(),
        }
    }
    pub fn on_palette_edited(&self, f: impl Fn(SharedString) + 'static) {
        self.state.callbacks.borrow_mut().palette_edited = Some(Box::new(f));
    }
    pub fn invoke_palette_edited(&self, a0: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.palette_edited.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_palette_moved(&self, f: impl Fn(i32) + 'static) {
        self.state.callbacks.borrow_mut().palette_moved = Some(Box::new(f));
    }
    pub fn invoke_palette_moved(&self, a0: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.palette_moved.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_palette_activated(&self, f: impl Fn(i32) + 'static) {
        self.state.callbacks.borrow_mut().palette_activated = Some(Box::new(f));
    }
    pub fn invoke_palette_activated(&self, a0: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.palette_activated.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_otp_clicked(&self, f: impl Fn(SharedString, i32) + 'static) {
        self.state.callbacks.borrow_mut().otp_clicked = Some(Box::new(f));
    }
    pub fn invoke_otp_clicked(&self, a0: SharedString, a1: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.otp_clicked.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_otp_form_changed(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().otp_form_changed = Some(Box::new(f));
    }
    pub fn invoke_otp_form_changed(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.otp_form_changed.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_otp_form_accepted(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().otp_form_accepted = Some(Box::new(f));
    }
    pub fn invoke_otp_form_accepted(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.otp_form_accepted.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_sort_column(&self, f: impl Fn(i32) + 'static) {
        self.state.callbacks.borrow_mut().sort_column = Some(Box::new(f));
    }
    pub fn invoke_sort_column(&self, a0: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.sort_column.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_filter_changed(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().filter_changed = Some(Box::new(f));
    }
    pub fn invoke_filter_changed(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.filter_changed.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_stat_spark_hovered(&self, f: impl Fn(i32, f32, f32) + 'static) {
        self.state.callbacks.borrow_mut().stat_spark_hovered = Some(Box::new(f));
    }
    pub fn invoke_stat_spark_hovered(&self, a0: i32, a1: f32, a2: f32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.stat_spark_hovered.as_ref() {
            Some(f) => f(a0, a1, a2),
            None => Default::default(),
        }
    }
    pub fn on_graph_hovered(&self, f: impl Fn(f32, f32) + 'static) {
        self.state.callbacks.borrow_mut().graph_hovered = Some(Box::new(f));
    }
    pub fn invoke_graph_hovered(&self, a0: f32, a1: f32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.graph_hovered.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_form_edited(&self, f: impl Fn(i32, SharedString) + 'static) {
        self.state.callbacks.borrow_mut().form_edited = Some(Box::new(f));
    }
    pub fn invoke_form_edited(&self, a0: i32, a1: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.form_edited.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_form_toggled(&self, f: impl Fn(i32, bool) + 'static) {
        self.state.callbacks.borrow_mut().form_toggled = Some(Box::new(f));
    }
    pub fn invoke_form_toggled(&self, a0: i32, a1: bool) {
        let cbs = self.state.callbacks.borrow();
        match cbs.form_toggled.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_form_chosen(&self, f: impl Fn(i32, i32) + 'static) {
        self.state.callbacks.borrow_mut().form_chosen = Some(Box::new(f));
    }
    pub fn invoke_form_chosen(&self, a0: i32, a1: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.form_chosen.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_form_accepted(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().form_accepted = Some(Box::new(f));
    }
    pub fn invoke_form_accepted(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.form_accepted.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_form_json(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().form_json = Some(Box::new(f));
    }
    pub fn invoke_form_json(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.form_json.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_editor_mode_chosen(&self, f: impl Fn(i32) + 'static) {
        self.state.callbacks.borrow_mut().editor_mode_chosen = Some(Box::new(f));
    }
    pub fn invoke_editor_mode_chosen(&self, a0: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.editor_mode_chosen.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_editor_accepted(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().editor_accepted = Some(Box::new(f));
    }
    pub fn invoke_editor_accepted(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.editor_accepted.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_routes_clicked(&self, f: impl Fn(SharedString, i32) + 'static) {
        self.state.callbacks.borrow_mut().routes_clicked = Some(Box::new(f));
    }
    pub fn invoke_routes_clicked(&self, a0: SharedString, a1: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.routes_clicked.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_manage_groups_clicked(&self, f: impl Fn(SharedString, i32) + 'static) {
        self.state.callbacks.borrow_mut().manage_groups_clicked = Some(Box::new(f));
    }
    pub fn invoke_manage_groups_clicked(&self, a0: SharedString, a1: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.manage_groups_clicked.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_settings_tab_selected(&self, f: impl Fn(i32) + 'static) {
        self.state.callbacks.borrow_mut().settings_tab_selected = Some(Box::new(f));
    }
    pub fn invoke_settings_tab_selected(&self, a0: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.settings_tab_selected.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_settings_text_edited(&self, f: impl Fn(i32, SharedString) + 'static) {
        self.state.callbacks.borrow_mut().settings_text_edited = Some(Box::new(f));
    }
    pub fn invoke_settings_text_edited(&self, a0: i32, a1: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.settings_text_edited.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_settings_key_recorded(
        &self,
        f: impl Fn(i32, SharedString, bool, bool, bool, bool) + 'static,
    ) {
        self.state.callbacks.borrow_mut().settings_key_recorded = Some(Box::new(f));
    }
    pub fn invoke_settings_key_recorded(
        &self,
        a0: i32,
        a1: SharedString,
        a2: bool,
        a3: bool,
        a4: bool,
        a5: bool,
    ) {
        let cbs = self.state.callbacks.borrow();
        match cbs.settings_key_recorded.as_ref() {
            Some(f) => f(a0, a1, a2, a3, a4, a5),
            None => Default::default(),
        }
    }
    pub fn on_settings_toggled(&self, f: impl Fn(i32, bool) + 'static) {
        self.state.callbacks.borrow_mut().settings_toggled = Some(Box::new(f));
    }
    pub fn invoke_settings_toggled(&self, a0: i32, a1: bool) {
        let cbs = self.state.callbacks.borrow();
        match cbs.settings_toggled.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_settings_chosen(&self, f: impl Fn(i32, i32) + 'static) {
        self.state.callbacks.borrow_mut().settings_chosen = Some(Box::new(f));
    }
    pub fn invoke_settings_chosen(&self, a0: i32, a1: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.settings_chosen.as_ref() {
            Some(f) => f(a0, a1),
            None => Default::default(),
        }
    }
    pub fn on_settings_accepted(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().settings_accepted = Some(Box::new(f));
    }
    pub fn invoke_settings_accepted(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.settings_accepted.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_action(&self, f: impl Fn(SharedString) + 'static) {
        self.state.callbacks.borrow_mut().action = Some(Box::new(f));
    }
    pub fn invoke_action(&self, a0: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.action.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_group_selected(&self, f: impl Fn(i32) + 'static) {
        self.state.callbacks.borrow_mut().group_selected = Some(Box::new(f));
    }
    pub fn invoke_group_selected(&self, a0: i32) {
        let cbs = self.state.callbacks.borrow();
        match cbs.group_selected.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_start_stop(&self, f: impl Fn() + 'static) {
        self.state.callbacks.borrow_mut().start_stop = Some(Box::new(f));
    }
    pub fn invoke_start_stop(&self) {
        let cbs = self.state.callbacks.borrow();
        match cbs.start_stop.as_ref() {
            Some(f) => f(),
            None => Default::default(),
        }
    }
    pub fn on_tun_toggled(&self, f: impl Fn(bool) + 'static) {
        self.state.callbacks.borrow_mut().tun_toggled = Some(Box::new(f));
    }
    pub fn invoke_tun_toggled(&self, a0: bool) {
        let cbs = self.state.callbacks.borrow();
        match cbs.tun_toggled.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_system_proxy_toggled(&self, f: impl Fn(bool) + 'static) {
        self.state.callbacks.borrow_mut().system_proxy_toggled = Some(Box::new(f));
    }
    pub fn invoke_system_proxy_toggled(&self, a0: bool) {
        let cbs = self.state.callbacks.borrow();
        match cbs.system_proxy_toggled.as_ref() {
            Some(f) => f(a0),
            None => Default::default(),
        }
    }
    pub fn on_prompt_accepted(
        &self,
        f: impl Fn(SharedString, SharedString, SharedString) + 'static,
    ) {
        self.state.callbacks.borrow_mut().prompt_accepted = Some(Box::new(f));
    }
    pub fn invoke_prompt_accepted(&self, a0: SharedString, a1: SharedString, a2: SharedString) {
        let cbs = self.state.callbacks.borrow();
        match cbs.prompt_accepted.as_ref() {
            Some(f) => f(a0, a1, a2),
            None => Default::default(),
        }
    }
}

/// What a generated accessor needs from the window: its properties and callbacks.
pub struct MainWindowState {
    pub props: std::cell::RefCell<MainWindowProps>,
    pub callbacks: std::cell::RefCell<MainWindowCallbacks>,
}

impl Default for MainWindowState {
    fn default() -> Self {
        Self {
            props: Default::default(),
            callbacks: Default::default(),
        }
    }
}
