#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub is_connected: bool,
    pub message: String,
    pub spool_used_bytes: Option<u64>,
    pub spool_max_bytes: Option<u64>,
    pub pending_uploads: Option<u64>,
    pub tenant_used_bytes: Option<u64>,
    pub tenant_quota_bytes: Option<u64>,
    pub tenant_monthly_used_bytes: Option<u64>,
    pub tenant_monthly_quota_bytes: Option<u64>,
}

#[flutter_rust_bridge::frb(sync)]
pub fn parse_metrics_response(status_code: u16, body: &str) -> ConnectionStatus {
    parse_metrics_response_for_tenant(status_code, body, "")
}

#[flutter_rust_bridge::frb(sync)]
pub fn parse_metrics_response_for_tenant(
    status_code: u16,
    body: &str,
    tenant_id: &str,
) -> ConnectionStatus {
    crate::session_core::parse_metrics_response_for_tenant(status_code, body, tenant_id)
}

#[flutter_rust_bridge::frb]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectMetadata {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified_epoch_ms: i64,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
    #[frb(default = false)]
    pub is_standalone: bool,
    pub s3n_bind: Option<String>,
}

impl ObjectMetadata {
    #[flutter_rust_bridge::frb(sync)]
    pub fn format_size(&self) -> String {
        format_bytes(self.size_bytes)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_folder(&self) -> bool {
        self.key.ends_with('/')
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_display_name(&self, prefix: String) -> String {
        if !prefix.is_empty() && self.key.starts_with(&prefix) {
            self.key[prefix.len()..].to_string()
        } else {
            self.key.clone()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3FolderListing {
    pub current_prefix: String,
    pub subfolders: Vec<String>,
    pub files: Vec<ObjectMetadata>,
}

#[flutter_rust_bridge::frb(sync)]
pub fn format_bytes(bytes: u64) -> String {
    crate::session_core::format_bytes_display(bytes)
}

#[derive(Clone, Debug, PartialEq)]
pub struct StorageQuotaInfo {
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub used_display: String,
    pub total_display: String,
    pub ratio: f64,
    pub monthly_used_bytes: u64,
    pub monthly_total_bytes: u64,
    pub monthly_used_display: String,
    pub monthly_total_display: String,
    pub monthly_ratio: f64,
    pub pending_uploads: u64,
}

#[flutter_rust_bridge::frb(sync)]
pub fn calculate_quota(used_bytes: u64, total_bytes: u64) -> StorageQuotaInfo {
    calculate_tenant_quota(used_bytes, total_bytes, 0, 0, 0)
}

#[flutter_rust_bridge::frb(sync)]
pub fn calculate_tenant_quota(
    used_bytes: u64,
    total_bytes: u64,
    monthly_used_bytes: u64,
    monthly_total_bytes: u64,
    pending_uploads: u64,
) -> StorageQuotaInfo {
    crate::session_core::calculate_tenant_quota_info(
        used_bytes,
        total_bytes,
        monthly_used_bytes,
        monthly_total_bytes,
        pending_uploads,
    )
}
