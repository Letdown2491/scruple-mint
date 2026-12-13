use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::crypto::{merkle_leaf_hash, merkle_node_hash, Hash32};
use crate::error::{CoreError, CoreResult};
use crate::params::{MAX_TREE_LEAVES, TREE_DEPTH, TREE_ROTATION_THRESHOLD_LEAVES};
use crate::serde_hex::hex32_vec;

/// Empty leaf hash at level 0 (`[0u8; 32]`).
pub const EMPTY_LEAF_HASH: Hash32 = [0u8; 32];

/// Precomputed empty subtree hashes for levels `0..=TREE_DEPTH`.
/// - `empty_roots()[0] = [0u8; 32]` (empty leaf)
/// - `empty_roots()[h] = merkle_node_hash(empty_roots()[h - 1], empty_roots()[h - 1])`
pub fn empty_roots() -> &'static [Hash32; TREE_DEPTH + 1] {
    static ROOTS: OnceLock<[Hash32; TREE_DEPTH + 1]> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut arr = [[0u8; 32]; TREE_DEPTH + 1];
        arr[0] = EMPTY_LEAF_HASH;
        for h in 1..=TREE_DEPTH {
            arr[h] = merkle_node_hash(&arr[h - 1], &arr[h - 1]);
        }
        arr
    })
}

/// Depth-28 Merkle authentication path from leaf (level 0) to root (level 28).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerklePath {
    #[serde(with = "hex32_vec")]
    pub siblings: Vec<Hash32>,
}

impl MerklePath {
    pub fn from_array(siblings: [Hash32; TREE_DEPTH]) -> Self {
        Self {
            siblings: siblings.to_vec(),
        }
    }

    pub fn as_array(&self) -> CoreResult<[Hash32; TREE_DEPTH]> {
        self.siblings
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::InvalidMerklePath)
    }

    /// Compute the implied Merkle root for commitment `cm` at `leaf_index` using this path.
    pub fn compute_root(&self, cm: &Hash32, leaf_index: u32) -> CoreResult<Hash32> {
        if self.siblings.len() != TREE_DEPTH || leaf_index >= MAX_TREE_LEAVES {
            return Err(CoreError::InvalidMerklePath);
        }
        Ok(compute_merkle_root(cm, leaf_index, &self.siblings))
    }

    /// Verify that commitment `cm` at `leaf_index` authenticates against `expected_root`.
    pub fn verify(&self, cm: &Hash32, leaf_index: u32, expected_root: &Hash32) -> bool {
        self.compute_root(cm, leaf_index)
            .map(|root| root == *expected_root)
            .unwrap_or(false)
    }
}

fn compute_merkle_root(cm: &Hash32, leaf_index: u32, siblings: &[Hash32]) -> Hash32 {
    let mut current = merkle_leaf_hash(cm);
    let mut idx = leaf_index;
    for sibling in siblings {
        current = if (idx & 1) == 0 {
            merkle_node_hash(&current, sibling)
        } else {
            merkle_node_hash(sibling, &current)
        };
        idx >>= 1;
    }
    current
}

/// Verify a depth-28 Merkle authentication path for commitment `cm`.
pub fn verify_merkle_path(
    cm: &Hash32,
    leaf_index: u32,
    siblings: &[Hash32; TREE_DEPTH],
    expected_root: &Hash32,
) -> bool {
    leaf_index < MAX_TREE_LEAVES && compute_merkle_root(cm, leaf_index, siblings) == *expected_root
}

/// Depth-28 append-only incremental Merkle tree storing non-empty nodes sparsely.
///
/// Supports O(D) appends (`D = 28`), O(D) path computation for any historical leaf,
/// and bucketed subtree exports for privacy-preserving client sync.
#[derive(Debug, Clone)]
pub struct IncrementalMerkleTree {
    tree_id: u32,
    leaf_count: u32,
    /// Sparse map of `(level, index_at_level) -> Hash32` for populated nodes (`level` in `0..=TREE_DEPTH`).
    nodes: BTreeMap<(u8, u32), Hash32>,
}

impl IncrementalMerkleTree {
    pub fn new(tree_id: u32) -> Self {
        Self {
            tree_id,
            leaf_count: 0,
            nodes: BTreeMap::new(),
        }
    }

    pub fn tree_id(&self) -> u32 {
        self.tree_id
    }

    pub fn leaf_count(&self) -> u32 {
        self.leaf_count
    }

    /// Returns `true` when this tree has reached the 75% rotation trigger and a new active tree
    /// should be opened for incoming mints/outputs.
    pub fn should_rotate(&self) -> bool {
        self.leaf_count >= TREE_ROTATION_THRESHOLD_LEAVES
    }

    /// Returns `true` when no more leaves can be appended to this tree (`leaf_count == 2^28`).
    pub fn is_full(&self) -> bool {
        self.leaf_count >= MAX_TREE_LEAVES
    }

    /// Current root of the depth-28 Merkle tree.
    pub fn root(&self) -> Hash32 {
        self.node_at(TREE_DEPTH as u8, 0)
    }

    /// Lookup node hash at `(level, index)`, falling back to the precomputed empty subtree hash.
    pub fn node_at(&self, level: u8, index: u32) -> Hash32 {
        self.nodes
            .get(&(level, index))
            .copied()
            .unwrap_or_else(|| empty_roots()[level as usize])
    }

    /// Append a note commitment `cm` as the next leaf, returning its assigned `leaf_index`.
    pub fn append(&mut self, cm: &Hash32) -> CoreResult<u32> {
        if self.leaf_count >= MAX_TREE_LEAVES {
            return Err(CoreError::TreeFull(MAX_TREE_LEAVES));
        }
        let leaf_index = self.leaf_count;
        let mut current = merkle_leaf_hash(cm);
        let mut idx = leaf_index;
        self.nodes.insert((0, idx), current);

        for level in 0..(TREE_DEPTH as u8) {
            let sibling_idx = idx ^ 1;
            let sibling = self.node_at(level, sibling_idx);
            let parent = if (idx & 1) == 0 {
                merkle_node_hash(&current, &sibling)
            } else {
                merkle_node_hash(&sibling, &current)
            };
            idx >>= 1;
            self.nodes.insert((level + 1, idx), parent);
            current = parent;
        }

        self.leaf_count += 1;
        Ok(leaf_index)
    }

    /// Append a batch of commitments atomically, returning their assigned `leaf_indices`.
    pub fn append_batch(&mut self, commitments: &[Hash32]) -> CoreResult<Vec<u32>> {
        let needed = u64::from(self.leaf_count) + commitments.len() as u64;
        if needed > u64::from(MAX_TREE_LEAVES) {
            return Err(CoreError::TreeFull(MAX_TREE_LEAVES));
        }
        let mut indices = Vec::with_capacity(commitments.len());
        for cm in commitments {
            indices.push(self.append(cm)?);
        }
        Ok(indices)
    }

    /// Compute the depth-28 authentication path for `leaf_index` against the current root.
    pub fn proof(&self, leaf_index: u32) -> CoreResult<MerklePath> {
        if leaf_index >= self.leaf_count {
            return Err(CoreError::LeafIndexOutOfRange {
                index: leaf_index,
                leaf_count: self.leaf_count,
            });
        }
        let mut siblings = Vec::with_capacity(TREE_DEPTH);
        let mut idx = leaf_index;
        for level in 0..(TREE_DEPTH as u8) {
            siblings.push(self.node_at(level, idx ^ 1));
            idx >>= 1;
        }
        Ok(MerklePath { siblings })
    }

    /// Export a contiguous range of leaf hashes `[start_index, start_index + count)` plus the
    /// upper sibling path above the aligned bucket (for privacy-preserving subtree sync).
    pub fn export_leaf_bucket(
        &self,
        bucket_index: u32,
        bucket_height: u8,
    ) -> CoreResult<(Vec<Hash32>, Vec<Hash32>)> {
        if (bucket_height as usize) > TREE_DEPTH {
            return Err(CoreError::OutOfBounds(format!(
                "bucket_height {bucket_height} > TREE_DEPTH {TREE_DEPTH}"
            )));
        }
        let bucket_size = 1u32 << bucket_height;
        let start = bucket_index
            .checked_mul(bucket_size)
            .ok_or_else(|| CoreError::OutOfBounds("bucket start overflow".into()))?;
        if start >= MAX_TREE_LEAVES {
            return Err(CoreError::OutOfBounds("bucket index out of range".into()));
        }

        let mut leaves = Vec::with_capacity(bucket_size as usize);
        for offset in 0..bucket_size {
            leaves.push(self.node_at(0, start + offset));
        }

        let mut upper_siblings = Vec::with_capacity(TREE_DEPTH - bucket_height as usize);
        let mut idx = bucket_index;
        for level in bucket_height..(TREE_DEPTH as u8) {
            upper_siblings.push(self.node_at(level, idx ^ 1));
            idx >>= 1;
        }

        Ok((leaves, upper_siblings))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::compute_commitment;

    #[test]
    fn empty_tree_and_incremental_append_verify_all_paths() {
        let mut tree = IncrementalMerkleTree::new(0);
        assert_eq!(tree.root(), empty_roots()[TREE_DEPTH]);
        assert_eq!(tree.leaf_count(), 0);
        assert!(!tree.should_rotate());
        assert!(!tree.is_full());

        let fed = [0xAAu8; 32];
        let mut cms = Vec::new();
        for i in 0u64..37 {
            let note_id = [i as u8; 32];
            let cm = compute_commitment(&fed, 0, 100 + i, &[0u8; 32], &note_id).unwrap();
            let idx = tree.append(&cm).unwrap();
            assert_eq!(idx, i as u32);
            cms.push(cm);
        }

        let root = tree.root();
        assert_ne!(root, empty_roots()[TREE_DEPTH]);

        for (i, cm) in cms.iter().enumerate() {
            let path = tree.proof(i as u32).unwrap();
            assert_eq!(path.siblings.len(), TREE_DEPTH);
            assert!(path.verify(cm, i as u32, &root));
            let arr = path.as_array().unwrap();
            assert!(verify_merkle_path(cm, i as u32, &arr, &root));

            // Wrong leaf index must fail.
            assert!(!path.verify(cm, (i as u32) ^ 1, &root));
            // Tampered commitment must fail.
            let mut bad_cm = *cm;
            bad_cm[0] ^= 1;
            assert!(!path.verify(&bad_cm, i as u32, &root));
            // Wrong root must fail.
            let mut bad_root = root;
            bad_root[0] ^= 1;
            assert!(!path.verify(cm, i as u32, &bad_root));
        }

        // Out-of-range leaf proof fails.
        assert!(tree.proof(37).is_err());
    }

    #[test]
    fn bucket_export_reconstructs_full_path_privately() {
        let mut tree = IncrementalMerkleTree::new(0);
        let mut cms = Vec::new();
        for i in 0u8..20 {
            let cm = [i + 1; 32];
            tree.append(&cm).unwrap();
            cms.push(cm);
        }

        // Bucket height 4 = 16 leaves per bucket; bucket 1 holds leaves 16..32.
        let (leaves, upper_siblings) = tree.export_leaf_bucket(1, 4).unwrap();
        assert_eq!(leaves.len(), 16);
        assert_eq!(upper_siblings.len(), TREE_DEPTH - 4);
        assert_eq!(leaves[3], merkle_leaf_hash(&cms[19]));

        // Verify upper_siblings match proof(19)[4..28].
        let full_path = tree.proof(19).unwrap();
        assert_eq!(&full_path.siblings[4..], upper_siblings.as_slice());
    }
}
