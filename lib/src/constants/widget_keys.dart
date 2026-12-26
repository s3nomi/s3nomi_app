import 'package:flutter/foundation.dart' show Key, ValueKey;

/// Centralized registry of widget and semantic [Key]s across `s3nomi_app`.
///
/// Grouping all production widget keys here provides compile-time safety across
/// adaptive shells (`MaterialShell`, `CupertinoShell`, `FluentShell`), views,
/// and unit/driver test suites while eliminating raw string key literals.
abstract final class AppKeys {
  // ── Shell & Global App ─────────────────────────────────────────────────────
  static const Key errorWidgetRedactedMessage = Key(
    'error_widget_redacted_message',
  );
  static const ValueKey<String> fluentShell = ValueKey<String>('fluent_shell');
  static const ValueKey<String> cupertinoShell = ValueKey<String>(
    'cupertino_shell',
  );
  static const ValueKey<String> materialShell = ValueKey<String>(
    'material_shell',
  );
  static const Key appNavigationBar = Key('app_navigation_bar');
  static const Key appNavigationRail = Key('app_navigation_rail');
  static const Key appbarSnakeIcon = Key('appbar_snake_icon');
  static const Key navConnection = Key('nav_connection');
  static const Key navExplorer = Key('nav_explorer');
  static const Key openSettingsButton = Key('open_settings_button');
  static const Key dropdownBucket = Key('dropdown_bucket');
  static const Key btnAddBucket = Key('btn_add_bucket');
  static const Key btnDeleteBucket = Key('btn_delete_bucket');

  static ValueKey<String> explorerViewInstance(int connectionRevision) =>
      ValueKey<String>('explorer_$connectionRevision');

  // ── Connection & Vault Auth ────────────────────────────────────────────────
  static const Key viewConnection = Key('view_connection');
  static const Key inputEndpoint = Key('input_endpoint');
  static const Key insecureEndpointWarning = Key('insecure_endpoint_warning');
  static const Key inputTenant = Key('input_tenant');
  static const Key inputBucket = Key('input_bucket');
  static const Key inputAccessKey = Key('input_access_key');
  static const Key inputSecretKey = Key('input_secret_key');
  static const Key btnToggleSecretKeyVisibility = Key(
    'btn_toggle_secret_key_visibility',
  );
  static const Key inputPassphrase = Key('input_passphrase');
  static const Key btnTogglePassphraseVisibility = Key(
    'btn_toggle_passphrase_visibility',
  );
  static const Key inputConfirmPassphrase = Key('input_confirm_passphrase');
  static const Key btnToggleConfirmPassphraseVisibility = Key(
    'btn_toggle_confirm_passphrase_visibility',
  );
  static const Key passphraseConfirmMatchBadge = Key(
    'passphrase_confirm_match_badge',
  );
  static const Key passphraseStrengthBadge = Key('passphrase_strength_badge');
  static const Key btnConnect = Key('btn_connect');
  static const Key statusBanner = Key('status_banner');
  static const Key cardDevLocalServerSandbox = Key(
    'card_dev_local_server_sandbox',
  );
  static const Key noticeDevServerSandbox = Key('notice_dev_server_sandbox');
  static const Key btnStartLocalServer = Key('btn_start_local_server');
  static const Key btnResetLocalDevSandbox = Key('btn_reset_local_dev_sandbox');
  static const Key cardKeychainPersistence = Key('card_keychain_persistence');
  static const Key bannerKeychainHydrating = Key('banner_keychain_hydrating');
  static const Key switchRememberCredentials = Key(
    'switch_remember_credentials',
  );
  static const Key switchRememberVaultKey = Key('switch_remember_vault_key');
  static const Key noticeKeychainUnavailable = Key(
    'notice_keychain_unavailable',
  );
  static const Key btnLockVault = Key('btn_lock_vault');
  static const Key btnForgetCredentials = Key('btn_forget_credentials');

  // Local Vault Security Postures, Sealed Profiles & Recovery Kit Gate (`33.1`)
  static const Key bannerSecurityEpochDowngrade = Key(
    'banner_security_epoch_downgrade',
  );
  static const Key btnDismissSecurityEpochDowngrade = Key(
    'btn_dismiss_security_epoch_downgrade',
  );
  static const Key radioPostureColdKit = Key('radio_posture_cold_kit');
  static const Key radioPostureSealedProfile = Key(
    'radio_posture_sealed_profile',
  );
  static const Key radioPostureEphemeral = Key('radio_posture_ephemeral');
  static const Key btnImportColdRecoveryKit = Key(
    'btn_import_cold_recovery_kit',
  );
  static const Key btnPickColdRecoveryKitFile = Key(
    'btn_pick_cold_recovery_kit_file',
  );
  static const Key inputColdRecoveryKitToken = Key(
    'input_cold_recovery_kit_token',
  );
  static const Key inputColdBip39Phrase = Key('input_cold_bip39_phrase');
  static const Key btnUnlockWithBip39 = Key('btn_unlock_with_bip39');
  static const Key btnPickColdGuardianShares = Key(
    'btn_pick_cold_guardian_shares',
  );
  static const Key inputColdGuardianShares = Key('input_cold_guardian_shares');
  static const Key btnUnlockColdGuardianShares = Key(
    'btn_unlock_cold_guardian_shares',
  );
  static const Key inputLocalUnlockPassphrase = Key(
    'input_local_unlock_passphrase',
  );
  static const Key btnToggleLocalUnlockPassphraseVisibility = Key(
    'btn_toggle_local_unlock_passphrase_visibility',
  );
  static const Key switchAllowLowEntropyTabletPin = Key(
    'switch_allow_low_entropy_tablet_pin',
  );
  static const Key bannerLowEntropyTabletPinWarning = Key(
    'banner_low_entropy_tablet_pin_warning',
  );
  static const Key switchWebSealedProfileOptIn = Key(
    'switch_web_sealed_profile_opt_in',
  );
  static const Key bannerWebSealedProfileDisclosure = Key(
    'banner_web_sealed_profile_disclosure',
  );
  static const Key btnUnlockSealedLocalProfile = Key(
    'btn_unlock_sealed_local_profile',
  );
  static const Key btnSaveSealedLocalProfile = Key(
    'btn_save_sealed_local_profile',
  );
  static const Key btnDeleteSealedLocalProfile = Key(
    'btn_delete_sealed_local_profile',
  );
  static const Key cardSaveCompleteRecoveryKitGate = Key(
    'card_save_complete_recovery_kit_gate',
  );
  static const Key btnDownloadCompleteRecoveryKit = Key(
    'btn_download_complete_recovery_kit',
  );
  static const Key btnShowBip39RecoveryWords = Key(
    'btn_show_bip39_recovery_words',
  );
  static const Key cardBip39RecoveryWordsList = Key(
    'card_bip39_recovery_words_list',
  );
  static const Key checkboxConfirmRecoveryKitSaved = Key(
    'checkbox_confirm_recovery_kit_saved',
  );
  static const Key btnConfirmAndUnlockUploads = Key(
    'btn_confirm_and_unlock_uploads',
  );
  static const Key bannerRecoveryKitPlaintextNotice = Key(
    'banner_recovery_kit_plaintext_notice',
  );
  static const Key cardConnVaultPassphraseSetup = Key(
    'card_conn_vault_passphrase_setup',
  );
  static const Key inputConnVaultPassphrase = Key(
    'input_conn_vault_passphrase',
  );
  static const Key btnToggleConnVaultPassphraseVisibility = Key(
    'btn_toggle_conn_vault_passphrase_visibility',
  );
  static const Key inputConnVaultConfirmPassphrase = Key(
    'input_conn_vault_confirm_passphrase',
  );
  static const Key btnToggleConnVaultConfirmPassphraseVisibility = Key(
    'btn_toggle_conn_vault_confirm_passphrase_visibility',
  );
  static const Key switchConnVaultLowEntropyPin = Key(
    'switch_conn_vault_low_entropy_pin',
  );
  static const Key btnSubmitConnVaultPassphrase = Key(
    'btn_submit_conn_vault_passphrase',
  );
  static const Key btnCancelConnVaultPassphrase = Key(
    'btn_cancel_conn_vault_passphrase',
  );
  static const Key dialogConfirmWipeSealedLocalProfile = Key(
    'dialog_confirm_wipe_sealed_local_profile',
  );
  static const Key btnCancelWipeSealedLocalProfile = Key(
    'btn_cancel_wipe_sealed_local_profile',
  );
  static const Key btnConfirmWipeSealedLocalProfile = Key(
    'btn_confirm_wipe_sealed_local_profile',
  );
  static const Key bannerSealedProfileWipeFeedback = Key(
    'banner_sealed_profile_wipe_feedback',
  );
  static const Key btnDismissSealedProfileWipeFeedback = Key(
    'btn_dismiss_sealed_profile_wipe_feedback',
  );
  static const Key dialogConfirmOfflineCiphertextMode = Key(
    'dialog_confirm_offline_ciphertext_mode',
  );
  static const Key btnCancelOfflineCiphertextMode = Key(
    'btn_cancel_offline_ciphertext_mode',
  );
  static const Key btnConfirmOfflineCiphertextMode = Key(
    'btn_confirm_offline_ciphertext_mode',
  );
  static const Key panelAutodetectedOobRecovery = Key(
    'panel_autodetected_oob_recovery',
  );
  static const Key badgeAutodetectedOobSummary = Key(
    'badge_autodetected_oob_summary',
  );
  static const Key btnUseAutodetectedOobFiles = Key(
    'btn_use_autodetected_oob_files',
  );
  static const Key btnSwitchToAdvancedOobRecovery = Key(
    'btn_switch_to_advanced_oob_recovery',
  );
  static const Key btnBackToAutodetectedOobFiles = Key(
    'btn_back_to_autodetected_oob_files',
  );
  static const Key inputAutodetectedOobPassphrase = Key(
    'input_autodetected_oob_passphrase',
  );
  static const Key btnToggleAutodetectedOobPassphraseVisibility = Key(
    'btn_toggle_autodetected_oob_passphrase_visibility',
  );
  static const Key inputAutodetectedOobTenant = Key(
    'input_autodetected_oob_tenant',
  );

  // ── Storage Explorer ───────────────────────────────────────────────────────
  static const Key focusStorageExplorer = Key('focus_storage_explorer');
  static const Key viewStorageExplorer = Key('view_storage_explorer');
  static const Key viewBucketExplorer = Key('view_bucket_explorer');
  static const Key crumbRoot = Key('crumb_root');
  static const Key btnNavigateUp = Key('btn_navigate_up');
  static const Key btnNewFolder = Key('btn_new_folder');
  static const Key btnToggleFastMode = Key('btn_toggle_fast_mode');
  static const Key btnRefreshObjects = Key('btn_refresh_objects');
  static const Key fabUpload = Key('fab_upload');
  static const Key sheetUploadPicker = Key('sheet_upload_picker');
  static const Key btnPickFiles = Key('btn_pick_files');
  static const Key btnPickFolder = Key('btn_pick_folder');
  static const Key btnOpenCustomPayload = Key('btn_open_custom_payload');
  static const Key bannerGatewaySyncError = Key('banner_gateway_sync_error');
  static const Key textGatewaySyncError = Key('text_gateway_sync_error');
  static const Key btnRetryGatewaySync = Key('btn_retry_gateway_sync');
  static const Key btnDismissGatewaySyncError = Key(
    'btn_dismiss_gateway_sync_error',
  );
  static const Key progressSyncUpload = Key('progress_sync_upload');
  static const Key menuItemOpenFolder = Key('menu_item_open_folder');
  static const Key menuItemDownloadFolder = Key('menu_item_download_folder');
  static const Key menuItemDeleteFolder = Key('menu_item_delete_folder');
  static const Key menuItemDownloadFile = Key('menu_item_download_file');
  static const Key menuItemInspectFile = Key('menu_item_inspect_file');
  static const Key menuItemDeleteFile = Key('menu_item_delete_file');

  static Key breadcrumbSegment(String segmentId) => Key('crumb_$segmentId');
  static String subfolderItemValue(String folder) => 'subfolder_item_$folder';
  static ValueKey<String> subfolderItem(String folder) =>
      ValueKey<String>(subfolderItemValue(folder));
  static String fileItemValue(String objectKey) => 'file_item_$objectKey';
  static ValueKey<String> fileItem(String objectKey) =>
      ValueKey<String>(fileItemValue(objectKey));
  static Key folderTile(int i) => Key('tile_folder_$i');
  static Key folderGesture(int i) => Key('gesture_folder_$i');
  static Key folderOptions(int i) => Key('btn_folder_options_$i');
  static Key fileTile(int i) => Key('tile_object_$i');
  static Key fileGesture(int i) => Key('gesture_object_$i');
  static Key fileOptions(int i) => Key('btn_object_options_$i');
  static Key spooledBadge(int i) => Key('badge_spooled_$i');
  static Key scanningCard(String folderName) =>
      Key('card_scanning_$folderName');
  static Key scanningProgress(String folderName) =>
      Key('progress_scanning_$folderName');
  static Key uploadingFolderTile(String folderKey) =>
      Key('tile_uploading_folder_$folderKey');
  static Key pulsingBar(String folderKey) => Key('pulsing_bar_$folderKey');
  static Key folderSyncUploadProgress(String folderKey) =>
      Key('progress_sync_upload_$folderKey');
  static Key downloadingFolderTile(String folderKey) =>
      Key('tile_downloading_folder_$folderKey');
  static Key folderDownloadProgressBar(String folderKey) =>
      Key('progress_bar_download_$folderKey');
  static Key deletingFolderTile(String folderKey) =>
      Key('tile_deleting_folder_$folderKey');
  static Key folderDeleteProgressBar(String folderKey) =>
      Key('progress_bar_delete_$folderKey');

  // ── Upload & Payload Studio ────────────────────────────────────────────────
  static const Key dialogUpload = Key('dialog_upload');
  static const Key btnCloseUploadDialog = Key('btn_close_upload_dialog');
  static const Key inputObjectName = Key('input_object_name');
  static const Key inputPayloadContent = Key('input_payload_content');
  static const Key btnClearExternalPayload = Key('btn_clear_external_payload');
  static const Key inputLocalFilePath = Key('input_local_file_path');
  static const Key btnBrowseLocalFile = Key('btn_browse_local_file');
  static const Key btnLoadLocalFile = Key('btn_load_local_file');
  static const Key btnEncrypt = Key('btn_encrypt');
  static const Key btnGenerateRandom = Key('btn_generate_random');
  static const Key btnSliceChunk = Key('btn_slice_chunk');
  static const Key textSliceChunkInfo = Key('text_slice_chunk_info');
  static const Key textBlake3Hash = Key('text_blake3_hash');
  static const Key btnCancelUpload = Key('btn_cancel_upload');
  static const Key btnSubmitUpload = Key('btn_submit_upload');

  // ── Settings & Diagnostics ─────────────────────────────────────────────────
  static const Key closeSettingsButton = Key('close_settings_button');
  static const Key settingsCategoryAppearance = Key(
    'settings_category_appearance',
  );
  static const Key settingsCategoryStorage = Key('settings_category_storage');
  static const Key settingsCategorySecurity = Key('settings_category_security');
  static const Key settingsCategoryRecovery = Key('settings_category_recovery');
  static const Key settingsCategoryDiagnostics = Key(
    'settings_category_diagnostics',
  );
  static const Key themeModeSystem = Key('theme_mode_system');
  static const Key themeModeLight = Key('theme_mode_light');
  static const Key themeModeDark = Key('theme_mode_dark');
  static const Key layoutPrefAuto = Key('layout_pref_auto');
  static const Key layoutPrefDesktop = Key('layout_pref_desktop');
  static const Key layoutPrefCompact = Key('layout_pref_compact');
  static const Key designSystemAuto = Key('design_system_auto');
  static const Key designSystemMaterial = Key('design_system_material');
  static const Key designSystemCupertino = Key('design_system_cupertino');
  static const Key designSystemFluent = Key('design_system_fluent');
  static const Key languagePrefSystem = Key('language_pref_system');
  static const Key languagePrefEn = Key('language_pref_en');
  static const Key languagePrefEs = Key('language_pref_es');
  static const Key languagePrefAr = Key('language_pref_ar');
  static const Key languagePrefZh = Key('language_pref_zh');
  static const Key languagePrefRu = Key('language_pref_ru');
  static const Key languagePrefHi = Key('language_pref_hi');
  static const Key settingsFastModeToggle = Key('settings_fast_mode_toggle');
  static const Key btnSettingsLockVault = Key('btn_settings_lock_vault');
  static const Key btnSettingsForgetCredentials = Key(
    'btn_settings_forget_credentials',
  );
  static const Key cardDiagnosticLogs = Key('card_diagnostic_logs');
  static const Key textDiagnosticLogCount = Key('text_diagnostic_log_count');
  static const Key textDiagnosticsEmpty = Key('text_diagnostics_empty');
  static const Key btnCopyDiagnosticLogs = Key('btn_copy_diagnostic_logs');
  static const Key btnClearDiagnosticLogs = Key('btn_clear_diagnostic_logs');
  static const Key cardStorageQuota = Key('card_storage_quota');
  static const Key textQuotaStats = Key('text_quota_stats');
  static const Key textMonthlyQuotaStats = Key('text_monthly_quota_stats');
  static const Key textPendingUploads = Key('text_pending_uploads');

  static Key colorPreset(String presetName) => Key('preset_$presetName');
  static Key diagnosticLogEntry(int i) => Key('diagnostic_log_entry_$i');

  // ── Durability Inspector ───────────────────────────────────────────────────
  static const Key viewDurabilityInspector = Key('view_durability_inspector');
  static const Key btnBackDurability = Key('btn_back_durability');
  static const Key btnBackToExplorerEmpty = Key('btn_back_to_explorer_empty');
  static const Key textCoordDatamap = Key('text_coord_datamap');
  static const Key textCoordOffset = Key('text_coord_offset');
  static const Key textCoordLength = Key('text_coord_length');
  static const Key bannerSwarmVerified = Key('banner_swarm_verified');
  static const Key bannerSwarmPending = Key('banner_swarm_pending');

  // ── Snackbars ──────────────────────────────────────────────────────────────
  static const Key snackbarBucketAdded = Key('snackbar_bucket_added');
  static const Key snackbarBucketDeleted = Key('snackbar_bucket_deleted');
  static const Key snackbarBucketDeleteError = Key(
    'snackbar_bucket_delete_error',
  );
  static const Key snackbarDiagnosticsCopied = Key(
    'snackbar_diagnostics_copied',
  );
  static const Key snackbarDownloadSuccess = Key('snackbar_download_success');
  static const Key snackbarDownloadFailed = Key('snackbar_download_failed');
  static const Key snackbarDownloadFolderSuccess = Key(
    'snackbar_download_folder_success',
  );
  static const Key snackbarDownloadFolderWarning = Key(
    'snackbar_download_folder_warning',
  );
  static const Key snackbarDownloadFolderFailed = Key(
    'snackbar_download_folder_failed',
  );
  static const Key snackbarDropSuccess = Key('snackbar_drop_success');
  static const Key snackbarDropError = Key('snackbar_drop_error');
  static const Key snackbarEncryptionError = Key('snackbar_encryption_error');
  static const Key snackbarFileDeleted = Key('snackbar_file_deleted');
  static const Key snackbarFileDeleteError = Key('snackbar_file_delete_error');
  static const Key snackbarFolderCreateError = Key(
    'snackbar_folder_create_error',
  );
  static const Key snackbarFolderDeleted = Key('snackbar_folder_deleted');
  static const Key snackbarFolderDeleteError = Key(
    'snackbar_folder_delete_error',
  );
  static const Key snackbarFolderUploadPartial = Key(
    'snackbar_folder_upload_partial',
  );
  static const Key snackbarGatewaySyncError = Key(
    'snackbar_gateway_sync_error',
  );
  static const Key snackbarInvalidFolderName = Key(
    'snackbar_invalid_folder_name',
  );
  static const Key snackbarInvalidObjectKey = Key(
    'snackbar_invalid_object_key',
  );
  static const Key snackbarLocalFileError = Key('snackbar_local_file_error');
  static const Key snackbarLocalFileLoaded = Key('snackbar_local_file_loaded');
  static const Key snackbarUploadError = Key('snackbar_upload_error');

  // ── Confirmation & Action Dialogs ──────────────────────────────────────────
  static const Key dialogAddBucket = Key('dialog_add_bucket');
  static const Key inputNewBucketName = Key('input_new_bucket_name');
  static const Key textAddBucketError = Key('text_add_bucket_error');
  static const Key btnCancelAddBucket = Key('btn_cancel_add_bucket');
  static const Key btnConfirmAddBucket = Key('btn_confirm_add_bucket');
  static const Key dialogDeleteBucket = Key('dialog_delete_bucket');
  static const Key btnCancelDeleteBucket = Key('btn_cancel_delete_bucket');
  static const Key btnConfirmDeleteBucket = Key('btn_confirm_delete_bucket');
  static const Key inputNewFolderName = Key('input_new_folder_name');
  static const Key btnCancelNewFolder = Key('btn_cancel_new_folder');
  static const Key btnConfirmCreateFolder = Key('btn_confirm_create_folder');
  static const Key dialogConfirmDeleteFolder = Key(
    'dialog_confirm_delete_folder',
  );
  static const Key btnCancelDeleteFolder = Key('btn_cancel_delete_folder');
  static const Key btnConfirmDeleteFolder = Key('btn_confirm_delete_folder');
  static const Key dialogConfirmDeleteFile = Key('dialog_confirm_delete_file');
  static const Key btnCancelDeleteFile = Key('btn_cancel_delete_file');
  static const Key btnConfirmDeleteFile = Key('btn_confirm_delete_file');
  static const Key dialogConfirmOverwrite = Key('dialog_confirm_overwrite');
  static const Key btnOverwriteCancel = Key('btn_overwrite_cancel');
  static const Key btnOverwriteConfirm = Key('btn_overwrite_confirm');
  static const Key dialogResetLocalDevSandbox = Key(
    'dialog_reset_local_dev_sandbox',
  );
  static const Key btnCancelResetDevSandbox = Key(
    'btn_cancel_reset_dev_sandbox',
  );
  static const Key btnConfirmResetDevSandbox = Key(
    'btn_confirm_reset_dev_sandbox',
  );

  // Out-of-Band Reads, Raw Ciphertext Escape Hatch & Offline Recovery (`34.4`)
  static const Key menuItemDownloadRawCiphertext = Key(
    'menu_item_download_raw_ciphertext',
  );
  static const Key menuFolderDownloadRawCiphertext = Key(
    'menu_folder_download_raw_ciphertext',
  );
  static const Key dialogForceRawCiphertextDownload = Key(
    'dialog_force_raw_ciphertext_download',
  );
  static const Key btnCancelForceRawCiphertext = Key(
    'btn_cancel_force_raw_ciphertext',
  );
  static const Key btnConfirmForceRawCiphertext = Key(
    'btn_confirm_force_raw_ciphertext',
  );
  static const Key bannerReadOnlyOobRecovery = Key(
    'banner_read_only_oob_recovery',
  );
  static const Key btnExitReadOnlyOobRecovery = Key(
    'btn_exit_read_only_oob_recovery',
  );
  static const Key badgeShellReadOnlyOob = Key('badge_shell_read_only_oob');

  static const Key cardOobReadTelemetry = Key('card_oob_read_telemetry');
  static const Key statOobReadsCompleted = Key('stat_oob_reads_completed');
  static const Key statGatewaySpooledFallbacks = Key(
    'stat_gateway_spooled_fallbacks',
  );
  static const Key statGatewayUdpBlockedFallbacks = Key(
    'stat_gateway_udp_blocked_fallbacks',
  );

  static const Key btnExportSealedRecoveryManifest = Key(
    'btn_export_sealed_recovery_manifest',
  );
  static const Key btnExportNdjsonRecoveryManifest = Key(
    'btn_export_ndjson_recovery_manifest',
  );
  static const Key inputCustomOobBootstrapSeeds = Key(
    'input_custom_oob_bootstrap_seeds',
  );
  static const Key btnSaveCustomOobBootstrapSeeds = Key(
    'btn_save_custom_oob_bootstrap_seeds',
  );
  static const Key btnClearCustomOobBootstrapSeeds = Key(
    'btn_clear_custom_oob_bootstrap_seeds',
  );

  static const Key cardOfflineOobRecovery = Key('card_offline_oob_recovery');
  static const Key btnOpenOfflineOobRecoveryDialog = Key(
    'btn_open_offline_oob_recovery_dialog',
  );
  static const Key dialogOfflineOobRecovery = Key(
    'dialog_offline_oob_recovery',
  );
  static const Key btnPickOfflineRecoveryManifest = Key(
    'btn_pick_offline_recovery_manifest',
  );
  static const Key inputOfflineRecoveryBucket = Key(
    'input_offline_recovery_bucket',
  );
  static const Key inputOfflineRecoveryTenant = Key(
    'input_offline_recovery_tenant',
  );
  static const Key inputOfflineRecoveryPassphrase = Key(
    'input_offline_recovery_passphrase',
  );
  static const Key btnToggleOfflineRecoveryPassphraseVisibility = Key(
    'btn_toggle_offline_recovery_passphrase_visibility',
  );
  static const Key switchOfflineRecoveryRawOnly = Key(
    'switch_offline_recovery_raw_only',
  );
  static const Key inputOfflineRecoveryBootstrapSeeds = Key(
    'input_offline_recovery_bootstrap_seeds',
  );
  static const Key btnCancelOfflineOobRecovery = Key(
    'btn_cancel_offline_oob_recovery',
  );
  static const Key btnMountOfflineOobRecovery = Key(
    'btn_mount_offline_oob_recovery',
  );
  static const Key selectorOfflineRecoveryMethod = Key(
    'selector_offline_recovery_method',
  );
  static const Key btnOfflineMethodPassphrase = Key(
    'btn_offline_method_passphrase',
  );
  static const Key btnOfflineMethodKit = Key('btn_offline_method_kit');
  static const Key btnOfflineMethodBip39 = Key('btn_offline_method_bip39');
  static const Key btnOfflineMethodSealedProfile = Key(
    'btn_offline_method_sealed_profile',
  );
  static const Key btnOfflineMethodGuardian = Key(
    'btn_offline_method_guardian',
  );
  static const Key btnPickOfflineRecoveryKit = Key(
    'btn_pick_offline_recovery_kit',
  );
  static const Key inputOfflineRecoveryKitToken = Key(
    'input_offline_recovery_kit_token',
  );
  static const Key inputOfflineRecoveryBip39 = Key(
    'input_offline_recovery_bip39',
  );
  static const Key btnPickOfflineRecoverySealedProfile = Key(
    'btn_pick_offline_recovery_sealed_profile',
  );
  static const Key inputOfflineRecoveryLocalPassphrase = Key(
    'input_offline_recovery_local_passphrase',
  );
  static const Key btnToggleOfflineRecoveryLocalPassphraseVisibility = Key(
    'btn_toggle_offline_recovery_local_passphrase_visibility',
  );
  static const Key btnPickOfflineRecoveryGuardianShares = Key(
    'btn_pick_offline_recovery_guardian_shares',
  );
  static const Key inputOfflineRecoveryGuardianShares = Key(
    'input_offline_recovery_guardian_shares',
  );

  // Share Links, Upload Standalone Opt-In & Zero-Browser P2P Receiver (`35.3`)
  static const Key switchAllowLinkSharing = Key('switch_allow_link_sharing');
  static const Key badgeAllowLinkSharingLocked = Key(
    'badge_allow_link_sharing_locked',
  );
  static const Key btnOpenUploadShareOptions = Key(
    'btn_open_upload_share_options',
  );
  static const Key dialogExplorerUploadOptions = Key(
    'dialog_explorer_upload_options',
  );
  static const Key switchExplorerAllowLinkSharing = Key(
    'switch_explorer_allow_link_sharing',
  );
  static const Key btnExplorerUploadFilesWithOptions = Key(
    'btn_explorer_upload_files_with_options',
  );
  static const Key btnExplorerUploadFolderWithOptions = Key(
    'btn_explorer_upload_folder_with_options',
  );
  static const Key btnCancelExplorerUploadOptions = Key(
    'btn_cancel_explorer_upload_options',
  );
  static const Key menuItemShareFile = Key('menu_item_share_file');
  static const Key btnDurabilityShareLink = Key('btn_durability_share_link');
  static const Key dialogShareLink = Key('dialog_share_link');
  static const Key btnCloseShareDialog = Key('btn_close_share_dialog');
  static const Key bannerShareOpsecNotice = Key('banner_share_opsec_notice');
  static const Key switchShareIncludeFilename = Key(
    'switch_share_include_filename',
  );
  static const Key btnShareTtlNone = Key('btn_share_ttl_none');
  static const Key btnShareTtl1h = Key('btn_share_ttl_1h');
  static const Key btnShareTtl24h = Key('btn_share_ttl_24h');
  static const Key btnShareTtl7d = Key('btn_share_ttl_7d');
  static const Key btnShareTtl30d = Key('btn_share_ttl_30d');
  static const Key btnShareMaxOpensUnlimited = Key(
    'btn_share_max_opens_unlimited',
  );
  static const Key btnShareMaxOpensBurn = Key('btn_share_max_opens_burn');
  static const Key btnShareMaxOpens5 = Key('btn_share_max_opens_5');
  static const Key btnShareMaxOpens25 = Key('btn_share_max_opens_25');
  static const Key inputShareMaxOpens = Key('input_share_max_opens');
  static const Key btnCreateShareLink = Key('btn_create_share_link');
  static const Key cardCreatedShareLink = Key('card_created_share_link');
  static const Key textCreatedShareUrl = Key('text_created_share_url');
  static const Key badgeCreatedShareRawCiphertext = Key(
    'badge_created_share_raw_ciphertext',
  );
  static const Key btnCopyShareLink = Key('btn_copy_share_link');
  static const Key bannerShareDialogError = Key('banner_share_dialog_error');
  static const Key listActiveShareLinks = Key('list_active_share_links');
  static const Key shareListItem = Key('share_list_item');
  static const Key badgeShareAdminDisabled = Key('badge_share_admin_disabled');
  static const Key btnRevokeShareLink = Key('btn_revoke_share_link');
  static const Key dialogConfirmRawCiphertextShare = Key(
    'dialog_confirm_raw_ciphertext_share',
  );
  static const Key btnCancelRawCiphertextShare = Key(
    'btn_cancel_raw_ciphertext_share',
  );
  static const Key btnConfirmRawCiphertextShare = Key(
    'btn_confirm_raw_ciphertext_share',
  );

  static const Key cardOpenSharedLink = Key('card_open_shared_link');
  static const Key btnOpenSharedLinkDialog = Key('btn_open_shared_link_dialog');
  static const Key dialogOpenSharedLink = Key('dialog_open_shared_link');
  static const Key btnCloseOpenSharedLinkDialog = Key(
    'btn_close_open_shared_link_dialog',
  );
  static const Key inputOpenShareUrl = Key('input_open_share_url');
  static const Key btnPasteOpenShareUrl = Key('btn_paste_open_share_url');
  static const Key inputOpenShareOrigin = Key('input_open_share_origin');
  static const Key btnFetchSharedLinkCapsule = Key(
    'btn_fetch_shared_link_capsule',
  );
  static const Key bannerOpenShareError = Key('banner_open_share_error');
  static const Key cardOpenedShareDetails = Key('card_opened_share_details');
  static const Key textOpenedShareFilename = Key('text_opened_share_filename');
  static const Key textOpenedShareSize = Key('text_opened_share_size');
  static const Key badgeOpenedShareRawMode = Key('badge_opened_share_raw_mode');
  static const Key badgeOpenedShareBlake3Verified = Key(
    'badge_opened_share_blake3_verified',
  );
  static const Key btnDownloadOpenedShare = Key('btn_download_opened_share');
  static const Key btnSaveAsOpenedShare = Key('btn_save_as_opened_share');
  static const Key bannerOpenedShareSuccess = Key(
    'banner_opened_share_success',
  );

  // Post-Quantum Transport & Grover Passphrase Guardrails (`37.1`, `37.2`)
  static const Key settingsAllowEnterpriseOsRootsToggle = Key(
    'settings_allow_enterprise_os_roots_toggle',
  );
  static const Key badgeTlsInspectionActiveWarning = Key(
    'badge_tls_inspection_active_warning',
  );
  static const Key bannerShellTlsInspectionActive = Key(
    'banner_shell_tls_inspection_active',
  );
  static const Key btnGenerateQuantumSafePassphrase = Key(
    'btn_generate_quantum_safe_passphrase',
  );
  static const Key badgePassphrasePqMargin = Key('badge_passphrase_pq_margin');
  static const Key btnCopyGeneratedPassphrase = Key(
    'btn_copy_generated_passphrase',
  );

  // Tampered-Server Self-Attestation, Versioning & Zero-Email Notices (`38.1`, `38.2`)
  static const Key settingsPrivacyProxyReadToggle = Key(
    'settings_privacy_proxy_read_toggle',
  );
  static const Key badgePrivacyProxyReadActive = Key(
    'badge_privacy_proxy_read_active',
  );
  static const Key settingsBucketVersioningSelector = Key(
    'settings_bucket_versioning_selector',
  );
  static const Key btnVersioningUnversioned = Key('btn_versioning_unversioned');
  static const Key btnVersioningEconomicCoalesced = Key(
    'btn_versioning_economic_coalesced',
  );
  static const Key btnVersioningStrictS3 = Key('btn_versioning_strict_s3');
  static const Key bannerPendingAccountNotices = Key(
    'banner_pending_account_notices',
  );
  static const Key btnDismissPendingNoticesBanner = Key(
    'btn_dismiss_pending_notices_banner',
  );
  static const Key btnOpenAccountNoticesDialog = Key(
    'btn_open_account_notices_dialog',
  );
  static const Key dialogAccountNotices = Key('dialog_account_notices');
  static const Key bannerNoticeCounterDoxWarning = Key(
    'banner_notice_counter_dox_warning',
  );
  static const Key btnAcknowledgeAccountNotice = Key(
    'btn_acknowledge_account_notice',
  );
  static const Key btnCloseAccountNoticesDialog = Key(
    'btn_close_account_notices_dialog',
  );
  static const Key bannerSubscriptionLapsedRescue = Key(
    'banner_subscription_lapsed_rescue',
  );
  static const Key btnExportAndMountLapsedP2pRescue = Key(
    'btn_export_and_mount_lapsed_p2p_rescue',
  );
  static const Key bannerScheduledMaintenance = Key(
    'banner_scheduled_maintenance',
  );
  static const Key textScheduledMaintenanceWindow = Key(
    'text_scheduled_maintenance_window',
  );
  static const Key textScheduledMaintenanceBackupReminder = Key(
    'text_scheduled_maintenance_backup_reminder',
  );
  static const Key textScheduledMaintenanceSummary = Key(
    'text_scheduled_maintenance_summary',
  );
  static const Key btnBackupManifestMaintenanceBanner = Key(
    'btn_backup_manifest_maintenance_banner',
  );

  // Compromise-Proof Self-Updater & Release Attestation (`39.2`)
  static const Key cardSoftwareUpdatesAttestation = Key(
    'card_software_updates_attestation',
  );
  static const Key textCompiledReleaseAttestation = Key(
    'text_compiled_release_attestation',
  );
  static const Key btnCheckForUpdates = Key('btn_check_for_updates');
  static const Key cardUpdateCheckResult = Key('card_update_check_result');
  static const Key textUpdateTargetDigest = Key('text_update_target_digest');
  static const Key badgeUpdateWitnessDisposition = Key(
    'badge_update_witness_disposition',
  );
  static const Key bannerUpdateEpochRevoked = Key(
    'banner_update_epoch_revoked',
  );
  static const Key bannerUpdateManifestStaleWarning = Key(
    'banner_update_manifest_stale_warning',
  );
  static const Key bannerUpdateCheckError = Key('banner_update_check_error');
  static const Key btnInstallVerifiedApkUpdate = Key(
    'btn_install_verified_apk_update',
  );
  static const Key bannerApkUpdateInstallStatus = Key(
    'banner_apk_update_install_status',
  );

  // 3-Way Keyless Onboarding, SLOT4-SAS4-PIN4 Pairing & Path SIV (`33.2`)
  static const Key cardKeylessOnboarding = Key('card_keyless_onboarding');
  static const Key btnOnboardingTabScanQr = Key('btn_onboarding_tab_scan_qr');
  static const Key btnOnboardingTabImportKit = Key(
    'btn_onboarding_tab_import_kit',
  );
  static const Key btnOnboardingTabPairCode = Key(
    'btn_onboarding_tab_pair_code',
  );
  static const Key inputOnboardingQrPayload = Key(
    'input_onboarding_qr_payload',
  );
  static const Key btnPickOnboardingQrFile = Key('btn_pick_onboarding_qr_file');
  static const Key btnSubmitOnboardingQr = Key('btn_submit_onboarding_qr');
  static const Key btnPasteSetupTokenAndScrubClipboard = Key(
    'btn_paste_setup_token_and_scrub_clipboard',
  );
  static const Key bannerClipboardScrubbedNotice = Key(
    'banner_clipboard_scrubbed_notice',
  );
  static const Key inputPairRelaySiteOrigin = Key(
    'input_pair_relay_site_origin',
  );
  static const Key btnStartPairingCodeSession = Key(
    'btn_start_pairing_code_session',
  );
  static const Key btnCancelPairingCodeSession = Key(
    'btn_cancel_pairing_code_session',
  );
  static const Key textActivePairingCode = Key('text_active_pairing_code');
  static const Key textPairingCountdown = Key('text_pairing_countdown');
  static const Key btnPollPairingSlotNow = Key('btn_poll_pairing_slot_now');
  static const Key badgeVisualVaultFingerprint = Key(
    'badge_visual_vault_fingerprint',
  );
  static const Key cardAdvancedManualEntry = Key('card_advanced_manual_entry');
  static const Key btnToggleAdvancedManualEntry = Key(
    'btn_toggle_advanced_manual_entry',
  );
  static const Key connectionTabSignIn = Key('connection_tab_sign_in');
  static const Key connectionTabAdvanced = Key('connection_tab_advanced');
  static const Key connectionTabRecovery = Key('connection_tab_recovery');
  static const Key connectionTabSharedLink = Key('connection_tab_shared_link');
  static const Key selectorConnectionPathEncryptionMode = Key(
    'selector_connection_path_encryption_mode',
  );
  static const Key btnConnectionPathModeSiv = Key(
    'btn_connection_path_mode_siv',
  );
  static const Key btnConnectionPathModeCleartext = Key(
    'btn_connection_path_mode_cleartext',
  );
  static const Key selectorSettingsPathEncryptionMode = Key(
    'selector_settings_path_encryption_mode',
  );
  static const Key btnSettingsPathModeSiv = Key('btn_settings_path_mode_siv');
  static const Key btnSettingsPathModeCleartext = Key(
    'btn_settings_path_mode_cleartext',
  );
  static const Key bannerResealProfileAfterRotationPrompt = Key(
    'banner_reseal_profile_after_rotation_prompt',
  );
  static const Key btnConfirmResealProfileAfterRotation = Key(
    'btn_confirm_reseal_profile_after_rotation',
  );
  static const Key bannerInitialProfileSealPrompt = Key(
    'banner_initial_profile_seal_prompt',
  );
  static const Key inputInitialProfileSealPassphrase = Key(
    'input_initial_profile_seal_passphrase',
  );
  static const Key btnToggleInitialProfileSealPassphraseVisibility = Key(
    'btn_toggle_initial_profile_seal_passphrase_visibility',
  );
  static const Key switchInitialProfileSealLowEntropyPin = Key(
    'switch_initial_profile_seal_low_entropy_pin',
  );
  static const Key switchInitialProfileSealWebOptIn = Key(
    'switch_initial_profile_seal_web_opt_in',
  );
  static const Key btnConfirmInitialProfileSeal = Key(
    'btn_confirm_initial_profile_seal',
  );
  static const Key btnSkipInitialProfileSeal = Key(
    'btn_skip_initial_profile_seal',
  );
  static const Key btnScanOnboardingQrCamera = Key(
    'btn_scan_onboarding_qr_camera',
  );

  // Family Guardian Shamir Recovery & Safety Net (`40.2`)
  static const Key btnOpenGuardianRecoverySheet = Key(
    'btn_open_guardian_recovery_sheet',
  );
  static const Key btnOpenGuardianHelperSheet = Key(
    'btn_open_guardian_helper_sheet',
  );
  static const Key sheetGuardianRecovery = Key('sheet_guardian_recovery');
  static const Key btnGuardianWorkflowPhoneCall = Key(
    'btn_guardian_workflow_phone_call',
  );
  static const Key btnGuardianWorkflowOfflineScan = Key(
    'btn_guardian_workflow_offline_scan',
  );
  static const Key btnGuardianWorkflowHelperSend = Key(
    'btn_guardian_workflow_helper_send',
  );
  static const Key badgeGuardianQuorumProgress = Key(
    'badge_guardian_quorum_progress',
  );
  static const Key btnGuardianScanLocalCardCamera = Key(
    'btn_guardian_scan_local_card_camera',
  );
  static const Key btnGuardianPickLocalCardFile = Key(
    'btn_guardian_pick_local_card_file',
  );
  static const Key inputGuardianManualShareUri = Key(
    'input_guardian_manual_share_uri',
  );
  static const Key btnGuardianStageManualShare = Key(
    'btn_guardian_stage_manual_share',
  );
  static const Key btnGuardianClearStagedShares = Key(
    'btn_guardian_clear_staged_shares',
  );
  static const Key inputGuardianRescueRelayOrigin = Key(
    'input_guardian_rescue_relay_origin',
  );
  static const Key btnGuardianStartRescueCode = Key(
    'btn_guardian_start_rescue_code',
  );
  static const Key textGuardianActiveRescueCode = Key(
    'text_guardian_active_rescue_code',
  );
  static const Key textGuardianRescueCountdown = Key(
    'text_guardian_rescue_countdown',
  );
  static const Key btnGuardianPollRescueCodeNow = Key(
    'btn_guardian_poll_rescue_code_now',
  );
  static const Key btnGuardianCancelRescueCode = Key(
    'btn_guardian_cancel_rescue_code',
  );
  static const Key switchGuardianOfflineManifestMode = Key(
    'switch_guardian_offline_manifest_mode',
  );
  static const Key selectGuardianHeldShareDropdown = Key(
    'select_guardian_held_share_dropdown',
  );
  static const Key btnGuardianHelperPickShareFile = Key(
    'btn_guardian_helper_pick_share_file',
  );
  static const Key inputGuardianHelperPairingCode = Key(
    'input_guardian_helper_pairing_code',
  );
  static const Key inputGuardianHelperRelayOrigin = Key(
    'input_guardian_helper_relay_origin',
  );
  static const Key btnGuardianHelperSendShare = Key(
    'btn_guardian_helper_send_share',
  );
  static const Key btnCloseGuardianRecoverySheet = Key(
    'btn_close_guardian_recovery_sheet',
  );
  static const Key bannerPostGuardianRestoreStolenDevice = Key(
    'banner_post_guardian_restore_stolen_device',
  );
  static const Key btnDeactivateStolenDeviceAccess = Key(
    'btn_deactivate_stolen_device_access',
  );
  static const Key btnSupersedeStolenGuardianSet = Key(
    'btn_supersede_stolen_guardian_set',
  );
  static const Key btnDismissStolenDeviceBanner = Key(
    'btn_dismiss_stolen_device_banner',
  );
  static const Key cardSettingsFamilySafetyNet = Key(
    'card_settings_family_safety_net',
  );
  static const Key btnOpenGuardianSetupWizard = Key(
    'btn_open_guardian_setup_wizard',
  );
  static const Key dialogGuardianSetupWizard = Key(
    'dialog_guardian_setup_wizard',
  );
  static const Key selectGuardianQuorumPreset = Key(
    'select_guardian_quorum_preset',
  );
  static const Key switchGuardianIncludeManifestSnapshot = Key(
    'switch_guardian_include_manifest_snapshot',
  );
  static const Key switchGuardianPlainMatrixSheet = Key(
    'switch_guardian_plain_matrix_sheet',
  );
  static const Key btnMintFamilyGuardianSet = Key(
    'btn_mint_family_guardian_set',
  );
  static const Key btnExportGuardianShare1FridgeSvg = Key(
    'btn_export_guardian_share1_fridge_svg',
  );
  static const Key btnCloseGuardianSetupWizard = Key(
    'btn_close_guardian_setup_wizard',
  );
  static const Key cardSettingsFamilySharesHeld = Key(
    'card_settings_family_shares_held',
  );
  static const Key inputHeldGuardianShareNickname = Key(
    'input_held_guardian_share_nickname',
  );
  static const Key btnImportHeldGuardianShareFile = Key(
    'btn_import_held_guardian_share_file',
  );

  // Non-Persistent ACL Volume Warning (`42.1`)
  static const Key bannerNonPersistentAclWarning = Key(
    'banner_non_persistent_acl_warning',
  );

  // Centralized category / posture / advanced card keys
  static const Key btnPostureJumpImportKit = Key('btn_posture_jump_import_kit');
  static const Key btnPostureJumpRecovery = Key('btn_posture_jump_recovery');
  static const Key cardAdvancedGatewayCredentials = Key(
    'card_advanced_gateway_credentials',
  );
  static const Key cardAdvancedVaultPassphrase = Key(
    'card_advanced_vault_passphrase',
  );
  static Key settingsCategoryContent(Object category) =>
      ValueKey<String>('settings_category_content_$category');
  static Key connectionTabContent(Object tab) =>
      ValueKey<String>('connection_tab_content_$tab');

  static Key btnExportGuardianShareFile(int index) =>
      ValueKey<String>('btn_export_guardian_share_file_$index');
  static Key btnPreviewGuardianShareQr(int index) =>
      ValueKey<String>('btn_preview_guardian_share_qr_$index');
  static Key tileHeldGuardianShare(String shareId) =>
      ValueKey<String>('tile_held_guardian_share_$shareId');
  static Key btnForwardHeldGuardianShare(String shareId) =>
      ValueKey<String>('btn_forward_held_guardian_share_$shareId');
  static Key btnDeleteHeldGuardianShare(String shareId) =>
      ValueKey<String>('btn_delete_held_guardian_share_$shareId');

  // Shareable upload prompt, preference & re-upload promotion
  static const Key dialogAskUploadShareable = Key(
    'dialog_ask_upload_shareable',
  );
  static const Key toggleRememberShareableChoice = Key(
    'toggle_remember_shareable_choice',
  );
  static const Key btnUploadMakeShareable = Key('btn_upload_make_shareable');
  static const Key btnUploadStandardFast = Key('btn_upload_standard_fast');
  static const Key btnCancelShareablePrompt = Key(
    'btn_cancel_shareable_prompt',
  );
  static const Key dialogConfirmReuploadForShare = Key(
    'dialog_confirm_reupload_for_share',
  );
  static const Key btnCancelReuploadForShare = Key(
    'btn_cancel_reupload_for_share',
  );
  static const Key btnConfirmReuploadForShare = Key(
    'btn_confirm_reupload_for_share',
  );
  static const Key btnCancelReuploadForShareProgress = Key(
    'btn_cancel_reupload_for_share_progress',
  );
  static const Key settingsShareableUploadPreferenceCard = Key(
    'settings_shareable_upload_preference_card',
  );
  static const Key btnShareablePrefAsk = Key('btn_shareable_pref_ask');
  static const Key btnShareablePrefAlways = Key('btn_shareable_pref_always');
  static const Key btnShareablePrefNever = Key('btn_shareable_pref_never');

  // ConnVaultPassphraseSetupCard Save Profile / Ephemeral slider & active session view
  static const Key switchConnVaultSaveProfile = Key(
    'switch_conn_vault_save_profile',
  );
  static const Key dialogConfirmConnEphemeralMode = Key(
    'dialog_confirm_conn_ephemeral_mode',
  );
  static const Key btnCancelConnEphemeralMode = Key(
    'btn_cancel_conn_ephemeral_mode',
  );
  static const Key btnConfirmConnEphemeralMode = Key(
    'btn_confirm_conn_ephemeral_mode',
  );
  static const Key btnExitOfflineRecoveryFromConnection = Key(
    'btn_exit_offline_recovery_from_connection',
  );
  static const Key panelActiveVaultSession = Key('panel_active_vault_session');
  static const Key panelUnlockSavedLocalProfile = Key(
    'panel_unlock_saved_local_profile',
  );
  static const Key cardDatamapEncryptionPosture = Key(
    'card_datamap_encryption_posture',
  );
  static const Key badgeDatamapEncryptionPosture = Key(
    'badge_datamap_encryption_posture',
  );
}
