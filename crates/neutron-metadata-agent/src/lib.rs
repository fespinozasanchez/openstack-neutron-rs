pub mod haproxy;
pub mod proxy;

pub use haproxy::{
    OVN_METADATA_LISTEN_ADDR, OVN_METADATA_NAMESPACE_PREFIX, is_safe_network_id, namespace_name,
    render_haproxy_config,
};
pub use proxy::{
    MetadataError, MetadataForwarder, MetadataPortLookup, NETWORK_ID_HEADER, OvnSbPortLookup,
    ParsedMetadataRequest, ReqwestMetadataForwarder, UpstreamResponse, format_error_response,
    format_http_response, handle_unix_connection, parse_raw_http_request, process_metadata_request,
    sign_instance_id,
};
