//! The graph `fornax receipt issue` and `fornax corpus mine` fuse over.
//!
//! Same rule as the daemon's `compute_fusion` (FORNX-539):
//! [`fornax_verify::fusion::graph_or_projection`] over the persisted graph and
//! the claim's own findings. Nothing on the live claim path writes graph rows
//! yet, so without this a CLI fusion saw an empty graph and reached
//! `Unverified` for claims the daemon reports as verified.

use fornax_types::{Claim, EvidenceGraph};
use fornax_verify::fusion::graph_or_projection;

/// The persisted graph for `claim`, else a projection of its findings out of
/// `finding_rows` (the session's rows; other claims' rows are ignored).
pub(crate) async fn resolved_graph(
    store: &fornax_store::Store,
    claim: &Claim,
    session_id: &str,
    finding_rows: &[fornax_store::FindingRow],
) -> anyhow::Result<EvidenceGraph> {
    let claim_id = claim.id.to_string();
    let findings = finding_rows
        .iter()
        .filter(|r| r.claim_id == claim_id)
        .map(|r| r.to_finding())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("failed to decode a finding for claim {claim_id}: {e}"))?;
    let real = store
        .evidence_graph_for_claim(&claim_id, session_id)
        .await?;
    Ok(graph_or_projection(real, claim, &findings).0)
}
