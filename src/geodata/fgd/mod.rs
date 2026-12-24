//! Fletch GeoData v2 (`.fgd`): 8-byte aligned, zero-copy mmap GeoSite + GeoIP + ASN engine.
mod codec;
mod mmap;
mod query;

use codec::*;
pub use codec::{
    encode_asn_section, encode_geoip_payload, encode_geosite_v2_from_raw_louds,
    encode_geosite_v2_payload, FgdAsnInput, FgdGeoIpInput, FgdGeoSiteInput, FgdGeoSiteV2Entry,
    FgdGeoSiteV2Input, FgdGeoSiteViewV2,
};
pub(crate) use codec::{merge_ranges, wildcard_to_regex, IpUint};
pub(crate) use mmap::drain_arc;
pub use mmap::MmapBuf;
use query::*;
pub use query::{
    assemble_fgd_v2_bytes, assemble_fgd_v2_bytes_with_asn, compile_fgd_bytes, compile_fgd_v2_bytes,
    compile_fgd_v2_with_asn_bytes, unpack_fgd_zst, FgdCompileStats, FgdFile, FgdGeoIpHandle,
    FgdGeoIpView, FgdGeoSiteHandle, FgdInspectReport,
};
pub const FGD_MAGIC_V2: [u8; 4] = *b"FGD\x02";
pub const FGD_FLAG_HAS_ASN: u32 = 1 << 0;
pub const FASN_MAGIC: [u8; 4] = *b"FASN";
const HDR_LEN: usize = 64;
const DIR_LEN: usize = 32;
const GS_HDR_V2: usize = 128;
const GI_HDR: usize = 16;
const FASN_HDR: usize = 32;
const FASN_L1: usize = 65_537;
const GS_FLAG_LEGACY: u32 = 1;
const GS_FLAG_FLAT: u32 = 2;
const GS_FLAG_S64: u32 = 4;
const LF_EX: u8 = 1;
const LF_SU: u8 = 2;
const LF_SUB: u8 = 4;
const LF_ATTR: u8 = 8;
const LF_MEX: u8 = 16;
const LF_MSU: u8 = 32;
const LF_PID32: u8 = 64;
const LF_HL16: u8 = 128;
const HOT_GS: &[&str] = &[
    "cn",
    "private",
    "gfw",
    "geolocation-!cn",
    "category-ads-all",
    "google",
    "apple",
    "openai",
    "microsoft",
    "github",
    "youtube",
    "telegram",
    "cloudflare",
    "netflix",
    "bilibili",
    "tiktok",
    "steam",
    "discord",
];
const HOT_GI: &[&str] = &[
    "cn",
    "private",
    "us",
    "jp",
    "hk",
    "sg",
    "tw",
    "kr",
    "gb",
    "de",
    "cloudflare",
    "google",
    "telegram",
];
pub(crate) use crate::common::normalize_ip;
