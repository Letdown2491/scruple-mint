use serde::{Deserialize, Serialize};

use crate::crypto::{blake3_domain, Hash32, HASH_LEN};
use crate::error::{CoreError, CoreResult};
use crate::params::{
    is_supported_addr_version, Network, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    MAX_MULTISIG_KEYS,
};
use crate::sqisign::PK_LEN;

const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Derive a 32-byte v1 Scruple address hash from an 83-byte SQIsign Level 1 public key,
/// matching `scruple::crypto::address_hash_from_pubkey` bit-for-bit.
pub fn address_hash_from_pubkey(pk_bytes: &[u8; PK_LEN]) -> Hash32 {
    blake3_domain(b"scruple-addr-v1", pk_bytes)
}

/// Derive a 32-byte v2 Scruple M-of-N multisig address hash from a threshold and strictly ascending
/// 83-byte SQIsign Level 1 public keys, matching `scruple::crypto::multisig_address_hash` bit-for-bit.
pub fn multisig_address_hash(threshold: u8, pubkeys: &[[u8; PK_LEN]]) -> CoreResult<Hash32> {
    if pubkeys.is_empty() || pubkeys.len() > MAX_MULTISIG_KEYS {
        return Err(CoreError::InvalidMultisigParams(format!(
            "key count {} out of range 1..={MAX_MULTISIG_KEYS}",
            pubkeys.len()
        )));
    }
    if threshold == 0 || (threshold as usize) > pubkeys.len() {
        return Err(CoreError::InvalidMultisigParams(format!(
            "threshold {threshold} out of range 1..={}",
            pubkeys.len()
        )));
    }
    for w in pubkeys.windows(2) {
        if w[0] >= w[1] {
            return Err(CoreError::InvalidMultisigParams(
                "multisig pubkeys must be strictly sorted ascending without duplicates".into(),
            ));
        }
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"scruple-addr-v2");
    hasher.update(&[threshold, pubkeys.len() as u8]);
    for pk in pubkeys {
        hasher.update(pk);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Convenience helper: sorts a copy of `pubkeys` ascending (rejecting duplicates), computes the v2
/// multisig address hash, and formats it as a network-scoped Bech32m address.
pub fn format_multisig_address_bech32m(
    network: Network,
    threshold: u8,
    pubkeys: &[[u8; PK_LEN]],
) -> CoreResult<(Hash32, String)> {
    let mut sorted = pubkeys.to_vec();
    sorted.sort_unstable();
    let hash = multisig_address_hash(threshold, &sorted)?;
    let addr = format_address_bech32m(network, ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash);
    Ok((hash, addr))
}

/// Format a versioned Scruple address in legacy hex (`xsl1:<64-hex>` or `xsl2:<64-hex>`).
pub fn format_address(version: u8, hash: &Hash32) -> String {
    format!("xsl{version}:{}", hex::encode(hash))
}

/// Return the canonical BIP-350 Bech32m HRP for `network` (`"xsl"`, `"txsl"`, `"dxsl"`).
pub const fn network_address_hrp(network: Network) -> &'static str {
    network.hrp()
}

#[inline]
fn bech32_polymod_step(chk: &mut u32, v: u8) {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let top = *chk >> 25;
    *chk = ((*chk & 0x01ff_ffff) << 5) ^ u32::from(v);
    for (i, &g) in GEN.iter().enumerate() {
        if ((top >> i) & 1) != 0 {
            *chk ^= g;
        }
    }
}

fn bech32_polymod_hrp_data(hrp: &str, data: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    for b in hrp.bytes() {
        bech32_polymod_step(&mut chk, b >> 5);
    }
    bech32_polymod_step(&mut chk, 0);
    for b in hrp.bytes() {
        bech32_polymod_step(&mut chk, b & 31);
    }
    for &v in data {
        bech32_polymod_step(&mut chk, v);
    }
    chk
}

fn bech32m_create_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut chk = bech32_polymod_hrp_data(hrp, data);
    for _ in 0..6 {
        bech32_polymod_step(&mut chk, 0);
    }
    let polymod = chk ^ BECH32M_CONST;
    let mut checksum = [0u8; 6];
    for (i, slot) in checksum.iter_mut().enumerate() {
        *slot = ((polymod >> (5 * (5 - i))) & 31) as u8;
    }
    checksum
}

fn bech32m_verify_checksum(hrp: &str, data: &[u8]) -> bool {
    bech32_polymod_hrp_data(hrp, data) == BECH32M_CONST
}

fn convert_bits(data: &[u8], from_bits: u32, to_bits: u32, pad: bool) -> CoreResult<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1u32 << to_bits) - 1;
    let mut out = Vec::with_capacity((data.len() * from_bits as usize).div_ceil(to_bits as usize));
    for &val in data {
        let v = u32::from(val);
        if (v >> from_bits) != 0 {
            return Err(CoreError::InvalidAddress("invalid base32 value".into()));
        }
        acc = (acc << from_bits) | v;
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(CoreError::InvalidAddress(
            "non-zero padding in Bech32m address".into(),
        ));
    }
    Ok(out)
}

/// Format a Scruple address using BIP-350 Bech32m with network-scoped HRP and a 6-character BCH
/// checksum (`xsl1p...` mainnet v1, `xsl1z...` mainnet v2, `txsl1...` testnet, `dxsl1...` devnet).
///
/// Matches `scruple::crypto::format_address_bech32m` bit-for-bit.
pub fn format_address_bech32m(network: Network, version: u8, hash: &Hash32) -> String {
    let hrp = network_address_hrp(network);
    let mut data = Vec::with_capacity(1 + 52);
    data.push(version & 31);
    let words = convert_bits(hash, 8, 5, true).expect("32-byte hash converts to 5-bit words");
    data.extend_from_slice(&words);
    let checksum = bech32m_create_checksum(hrp, &data);

    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data.into_iter().chain(checksum) {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    out
}

/// Strictly parse a BIP-350 Bech32m Scruple address (`xsl1...`, `txsl1...`, `dxsl1...`).
pub fn parse_bech32m_address(s: &str) -> CoreResult<(Network, u8, Hash32)> {
    let s = s.trim();
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(CoreError::InvalidAddress(
            "Bech32m address must not mix uppercase and lowercase characters".into(),
        ));
    }
    if s.bytes().any(|b| !(33..=126).contains(&b)) {
        return Err(CoreError::InvalidAddress(
            "Bech32m address contains invalid ASCII characters".into(),
        ));
    }
    let lower = s.to_ascii_lowercase();
    let sep = lower.rfind('1').ok_or_else(|| {
        CoreError::InvalidAddress(
            "invalid address format (expected Bech32m xsl1.../txsl1.../dxsl1...)".into(),
        )
    })?;
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    let network = Network::from_hrp(hrp).ok_or_else(|| {
        CoreError::InvalidAddress(format!(
            "unknown Scruple address prefix {hrp:?} (expected 'xsl', 'txsl', or 'dxsl')"
        ))
    })?;
    if data_part.len() < 7 {
        return Err(CoreError::InvalidAddress(
            "Bech32m address payload too short".into(),
        ));
    }

    let mut values = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let pos = BECH32_CHARSET.iter().position(|&c| c == b).ok_or_else(|| {
            CoreError::InvalidAddress(format!("invalid Bech32m character {:?}", b as char))
        })?;
        values.push(pos as u8);
    }
    if !bech32m_verify_checksum(hrp, &values) {
        return Err(CoreError::InvalidAddress(
            "invalid Bech32m address checksum (possible typo)".into(),
        ));
    }

    let payload = &values[..values.len() - 6];
    let version = payload[0];
    if !is_supported_addr_version(version) {
        return Err(CoreError::InvalidAddress(format!(
            "unsupported address version {version}"
        )));
    }
    let decoded = convert_bits(&payload[1..], 5, 8, false)?;
    let hash: Hash32 = decoded.try_into().map_err(|_| {
        CoreError::InvalidAddress("Bech32m address hash must be exactly 32 bytes".into())
    })?;
    Ok((network, version, hash))
}

/// Strictly parse a Bech32m address and enforce that its network matches `expected`
/// (rejecting legacy unchecksummed hex and cross-network addresses).
pub fn parse_bech32m_for_network(s: &str, expected: Network) -> CoreResult<(u8, Hash32)> {
    let (net, ver, hash) = parse_bech32m_address(s)?;
    if net != expected {
        return Err(CoreError::NetworkMismatch(format!(
            "address is for {net} ({}1...), but active network is {expected} ({}1...)",
            net.hrp(),
            expected.hrp()
        )));
    }
    Ok((ver, hash))
}

fn parse_legacy_hex_address(s: &str) -> CoreResult<(u8, Hash32)> {
    let (prefix, hex_part) = s.split_once(':').ok_or_else(|| {
        CoreError::InvalidAddress("address must look like xsl1:<64-hex> or xsl2:<64-hex>".into())
    })?;
    let ver_str = prefix
        .strip_prefix("xsl")
        .ok_or_else(|| CoreError::InvalidAddress("address prefix must start with 'xsl'".into()))?;
    if ver_str.is_empty()
        || !ver_str.bytes().all(|b| b.is_ascii_digit())
        || (ver_str.len() > 1 && ver_str.starts_with('0'))
    {
        return Err(CoreError::InvalidAddress(
            "invalid address version number".into(),
        ));
    }
    let version: u8 = ver_str
        .parse()
        .map_err(|_| CoreError::InvalidAddress("invalid address version number".into()))?;
    if !is_supported_addr_version(version) {
        return Err(CoreError::InvalidAddress(format!(
            "unsupported address version {version}"
        )));
    }
    if hex_part.len() != HASH_LEN * 2 {
        return Err(CoreError::InvalidAddress(
            "address hash must be 64 hex chars (32 bytes)".into(),
        ));
    }
    let raw = hex::decode(hex_part)
        .map_err(|e| CoreError::InvalidAddress(format!("invalid hex in address: {e}")))?;
    let hash: Hash32 = raw
        .try_into()
        .map_err(|_| CoreError::InvalidAddress("address hash must be exactly 32 bytes".into()))?;
    Ok((version, hash))
}

/// Parse either a checksummed network-scoped Bech32m address (`xsl1...`, `txsl1...`, `dxsl1...`)
/// or a legacy hex address (`xsl1:<64-hex>`, `xsl2:<64-hex>`).
pub fn parse_address_with_network(s: &str) -> CoreResult<(Option<Network>, u8, Hash32)> {
    let trimmed = s.trim();
    if trimmed.contains(':') {
        let (ver, hash) = parse_legacy_hex_address(trimmed)?;
        Ok((None, ver, hash))
    } else {
        let (net, ver, hash) = parse_bech32m_address(trimmed)?;
        Ok((Some(net), ver, hash))
    }
}

/// Parse a Scruple address and verify that any network-scoped Bech32m prefix matches `expected`.
/// Returns `(version, addr_hash, is_legacy_unchecksummed)`.
pub fn parse_address_for_network(s: &str, expected: Network) -> CoreResult<(u8, Hash32, bool)> {
    let (net_opt, ver, hash) = parse_address_with_network(s)?;
    match net_opt {
        Some(net) if net != expected => Err(CoreError::NetworkMismatch(format!(
            "address is for {net} ({}1...), but active network is {expected} ({}1...)",
            net.hrp(),
            expected.hrp()
        ))),
        Some(_) => Ok((ver, hash, false)),
        None => Ok((ver, hash, true)),
    }
}

/// Parse a formatted Scruple address into `(version, hash)`.
pub fn parse_address(s: &str) -> CoreResult<(u8, Hash32)> {
    let (_net, ver, hash) = parse_address_with_network(s)?;
    Ok((ver, hash))
}

/// Typed representation of a validated network-scoped Scruple address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScrupleAddress {
    pub network: Network,
    pub version: u8,
    pub hash: Hash32,
}

impl ScrupleAddress {
    pub fn new(network: Network, version: u8, hash: Hash32) -> CoreResult<Self> {
        if !is_supported_addr_version(version) {
            return Err(CoreError::InvalidAddress(format!(
                "unsupported address version {version}"
            )));
        }
        Ok(Self {
            network,
            version,
            hash,
        })
    }

    pub fn from_v1_pubkey(network: Network, pubkey: &[u8; PK_LEN]) -> Self {
        Self {
            network,
            version: ADDR_VERSION_SQISIGN_L1,
            hash: address_hash_from_pubkey(pubkey),
        }
    }

    pub fn from_v2_multisig(
        network: Network,
        threshold: u8,
        pubkeys: &[[u8; PK_LEN]],
    ) -> CoreResult<Self> {
        let mut sorted = pubkeys.to_vec();
        sorted.sort_unstable();
        let hash = multisig_address_hash(threshold, &sorted)?;
        Ok(Self {
            network,
            version: ADDR_VERSION_MULTISIG_SQISIGN_L1,
            hash,
        })
    }

    pub fn to_bech32m(&self) -> String {
        format_address_bech32m(self.network, self.version, &self.hash)
    }

    pub fn parse_bech32m(s: &str, expected_network: Network) -> CoreResult<Self> {
        let (version, hash) = parse_bech32m_for_network(s, expected_network)?;
        Ok(Self {
            network: expected_network,
            version,
            hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bech32m_roundtrip_all_networks_and_versions() {
        let hash = [0x3au8; 32];
        for net in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            for ver in [ADDR_VERSION_SQISIGN_L1, ADDR_VERSION_MULTISIG_SQISIGN_L1] {
                let encoded = format_address_bech32m(net, ver, &hash);
                let expected_prefix = format!("{}1{}", net.hrp(), if ver == 1 { 'p' } else { 'z' });
                assert!(
                    encoded.starts_with(&expected_prefix),
                    "expected {encoded} to start with {expected_prefix}"
                );
                assert_eq!(parse_bech32m_address(&encoded).unwrap(), (net, ver, hash));
                assert_eq!(
                    parse_bech32m_for_network(&encoded, net).unwrap(),
                    (ver, hash)
                );
                assert_eq!(
                    parse_address_for_network(&encoded, net).unwrap(),
                    (ver, hash, false)
                );
                // All-uppercase valid per BIP-350.
                assert_eq!(
                    parse_bech32m_address(&encoded.to_ascii_uppercase()).unwrap(),
                    (net, ver, hash)
                );

                // Mixed case rejected.
                let mut mixed = encoded.clone().into_bytes();
                mixed[0] = mixed[0].to_ascii_uppercase();
                assert!(parse_bech32m_address(&String::from_utf8(mixed).unwrap()).is_err());

                // Single-char typo rejected.
                let mut typo = encoded.clone().into_bytes();
                let idx = typo.len() - 3;
                typo[idx] = if typo[idx] == b'q' { b'p' } else { b'q' };
                assert!(parse_bech32m_address(&String::from_utf8(typo).unwrap()).is_err());
            }
        }

        // Strict cross-network rejection.
        let testnet_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &hash);
        assert!(matches!(
            parse_bech32m_for_network(&testnet_addr, Network::Mainnet),
            Err(CoreError::NetworkMismatch(_))
        ));
        assert!(matches!(
            parse_bech32m_for_network(&testnet_addr, Network::Devnet),
            Err(CoreError::NetworkMismatch(_))
        ));

        // Legacy hex rejected by strict Bech32m parser, accepted by compat parser with is_legacy=true.
        let legacy = format_address(ADDR_VERSION_MULTISIG_SQISIGN_L1, &hash);
        assert!(parse_bech32m_for_network(&legacy, Network::Mainnet).is_err());
        assert_eq!(
            parse_address_for_network(&legacy, Network::Mainnet).unwrap(),
            (ADDR_VERSION_MULTISIG_SQISIGN_L1, hash, true)
        );
    }

    #[test]
    fn multisig_address_hash_validates_ordering_and_bounds() {
        let pk1 = [0x10u8; PK_LEN];
        let pk2 = [0x20u8; PK_LEN];
        let pk3 = [0x30u8; PK_LEN];

        let h = multisig_address_hash(2, &[pk1, pk2, pk3]).unwrap();
        let (h_sorted, addr) =
            format_multisig_address_bech32m(Network::Mainnet, 2, &[pk3, pk1, pk2]).unwrap();
        assert_eq!(h, h_sorted);
        assert!(addr.starts_with("xsl1z"));

        // Unsorted / duplicate rejected.
        assert!(multisig_address_hash(2, &[pk2, pk1]).is_err());
        assert!(multisig_address_hash(2, &[pk1, pk1]).is_err());
        // Invalid threshold / count rejected.
        assert!(multisig_address_hash(0, &[pk1]).is_err());
        assert!(multisig_address_hash(2, &[pk1]).is_err());
        assert!(multisig_address_hash(1, &[]).is_err());
    }
}
