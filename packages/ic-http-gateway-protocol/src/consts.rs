pub(crate) static CACHE_HEADER_NAME: &str = "cache-control";
/// Headers that, like `Cache-Control`, response verification v1 does not certify and that
/// could redirect the client or set how long caches keep the response.
pub(crate) static V1_DENIED_HEADER_NAMES: &[&str] = &[
    "edge-control",
    "expires",
    "last-modified",
    "pragma",
    "refresh",
    "surrogate-control",
    "x-accel-expires",
];
pub(crate) static ACCEPT_ENCODING_HEADER_NAME: &str = "accept-encoding";

pub(crate) static DEFAULT_BOUNDARY_NODE_ENDPOINT: &str = "https://icp-api.io";
