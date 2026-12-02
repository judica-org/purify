// Copyright (c) 2026 Judica, Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#pragma once

#include <array>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "sha256_circuit_transcript.hpp"

namespace purify::bppp::candidate {

/**
 * V4 wire proof, intentionally distinct from the V3 proof.
 *
 * Native BP++ proofs use the backend's finite initial-commitment language.
 * Raw A, S, derived A_anch/P, public-mode commitment points, and every
 * intermediate public batch operation therefore must stay finite.
 * Reconstructed Cc and Q_off may use canonical zero33 identity encoding.
 * The constrained leaf permits more algebraic identity fixtures, but this
 * producer/verifier pair intentionally exposes the finite native subset
 * until the underlying norm encoding supports infinity.
 */
struct CircuitZkNormArgProofV4 {
  PointBytes raw_commitment{};
  PointBytes mask_commitment{};
  ScalarBytes t2{};
  std::array<unsigned char, 32> public_commitment_dlog_nonce{};
  ScalarBytes public_commitment_dlog_response{};
  Bytes norm_proof;
};

/** Public precommitment and the proof whose transcript it fixes. */
struct CircuitZkNormArgPublicationV4 {
  CircuitPrecommitmentDigestV4 precommitment;
  CircuitZkNormArgProofV4 proof;
};

/** Validate canonical proof fields for an exact V4 mode and round count. */
[[nodiscard]] Status validate_circuit_zk_norm_arg_proof_v4_fixed_encoding(
    const CircuitZkNormArgProofV4 &proof,
    CircuitCommitmentModeV4 mode, std::size_t round_count,
    purify_secp_context *secp_context);

/** Validate a hidden-mode proof body's canonical fixed-shape encoding. */
[[nodiscard]] Status validate_circuit_zk_norm_arg_proof_v4_encoding(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgProofV4 &proof,
    purify_secp_context *secp_context);

/** Validate a public-mode proof body's canonical fixed-shape encoding. */
[[nodiscard]] Status
validate_circuit_zk_norm_arg_proof_v4_encoding_with_public_commitments(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgProofV4 &proof,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context);

/** Recompute the hidden proof's public precommitment from its fields. */
[[nodiscard]] Result<CircuitZkNormArgPublicationV4>
reconstruct_circuit_zk_norm_arg_publication_v4(
    const NativeBulletproofCircuit &circuit,
    CircuitZkNormArgProofV4 proof,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding);

/** Recompute the public proof's precommitment from its fields. */
[[nodiscard]] Result<CircuitZkNormArgPublicationV4>
reconstruct_circuit_zk_norm_arg_publication_v4_with_public_commitments(
    const NativeBulletproofCircuit &circuit,
    CircuitZkNormArgProofV4 proof,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding);

/**
 * Outer-authenticated V4 statement with a pending inner norm obligation.
 *
 * `transcript_input` and `transcript` are the exact public witness and
 * challenges consumed by the recursive leaf relation. The pending residual
 * intentionally excludes the authenticated coefficient-opening term; it is
 * not an acceptance result and is normally nonzero.
 *
 * The raw generators are verifier-reconstructed inputs for the outer
 * leaf/basis bridge. The coefficient commitment and anchored offset in
 * `transcript_input` are likewise reconstructed here; neither is accepted as
 * a prover-supplied constant.
 */
class PreparedCircuitZkNormArgV4 {
public:
  [[nodiscard]] const CircuitTranscriptShapeV4 &shape() const noexcept {
    return shape_;
  }
  [[nodiscard]] const TranscriptDigest &circuit_binding_digest()
      const noexcept {
    return circuit_binding_digest_;
  }
  [[nodiscard]] const std::vector<PointBytes> &
  raw_generators() const noexcept {
    return raw_generators_;
  }
  [[nodiscard]] const CircuitProofTranscriptInputV4 &
  transcript_input() const noexcept {
    return transcript_input_;
  }
  [[nodiscard]] const CircuitProofTranscriptResultV4 &
  transcript() const noexcept {
    return transcript_;
  }
  [[nodiscard]] const NormArgProof &norm() const noexcept { return norm_; }
  [[nodiscard]] NormArgProof take_norm() && noexcept {
    return std::move(norm_);
  }
  [[nodiscard]] const PointBytes &pending_norm_residual() const noexcept {
    return pending_norm_residual_;
  }

private:
  PreparedCircuitZkNormArgV4(
      CircuitTranscriptShapeV4 shape,
      TranscriptDigest circuit_binding_digest,
      std::vector<PointBytes> raw_generators,
      CircuitProofTranscriptInputV4 transcript_input,
      CircuitProofTranscriptResultV4 transcript, NormArgProof norm,
      PointBytes pending_norm_residual)
      : shape_(std::move(shape)),
        circuit_binding_digest_(std::move(circuit_binding_digest)),
        raw_generators_(std::move(raw_generators)),
        transcript_input_(std::move(transcript_input)),
        transcript_(std::move(transcript)), norm_(std::move(norm)),
        pending_norm_residual_(pending_norm_residual) {}

  CircuitTranscriptShapeV4 shape_;
  TranscriptDigest circuit_binding_digest_{};
  std::vector<PointBytes> raw_generators_;
  CircuitProofTranscriptInputV4 transcript_input_;
  CircuitProofTranscriptResultV4 transcript_;
  NormArgProof norm_;
  PointBytes pending_norm_residual_{};

  friend Result<std::optional<PreparedCircuitZkNormArgV4>>
  prepare_circuit_zk_norm_arg_v4_impl(
      const NativeBulletproofCircuit &,
      const CircuitZkNormArgPublicationV4 &,
      std::span<const PointBytes>, purify_secp_context *,
      std::span<const unsigned char>, bool,
      ExperimentalCircuitBackend *, const std::span<const PointBytes> *);
};

Result<std::optional<PreparedCircuitZkNormArgV4>>
prepare_circuit_zk_norm_arg_v4_impl(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgPublicationV4 &publication,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    bool externalize_commitments,
    ExperimentalCircuitBackend *cache,
    // Negative tests only: points to anchor the norm relation to instead of
    // `public_commitments`, which then enter only the precommitment and the
    // Schnorr check. Every verifier passes null, and a build without the
    // test suite refuses anything else. See circuit_proof_test_support.hpp.
    const std::span<const PointBytes> *split_relation_commitments = nullptr);

/** Verifier-derived constants needed by a constrained V4 parent leaf. */
struct CircuitNormParentConstantsV4 {
  TranscriptDigest circuit_binding_digest{};
  TranscriptDigest raw_generator_digest{};
  /** The precommitment the challenges below were derived from. */
  CircuitPrecommitmentDigestV4 precommitment;
  PointBytes coefficient_commitment{};
  PointBytes anchored_offset{};
};

/**
 * Derive public-leaf constants from the proof's public raw commitment.
 *
 * The precommitment is recomputed here from the circuit binding, the exact
 * ordered public commitments and the raw commitment; it is never taken from
 * the caller. A parent relation proves that the same precommitment is the
 * hash of its own witness for the public commitments and the raw commitment.
 * Because this side fixes the hash input, that witness must equal the public
 * commitments given here, so the relation's discrete-log check applies to
 * these exact points. A precommitment supplied by the prover would leave the
 * relation's public commitments unconstrained.
 */
[[nodiscard]] Result<CircuitNormParentConstantsV4>
derive_circuit_norm_parent_constants_v4_with_public_commitments(
    const NativeBulletproofCircuit &circuit,
    const PointBytes &raw_commitment,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding);

/**
 * Derive public-leaf constants from a precommitment the caller supplies.
 *
 * Nothing here shows that `precommitment` commits to `public_commitments`.
 * The caller must establish that by other means. Construction leaves use the
 * raw-commitment form above instead. The certificate nonce parent is the one
 * remaining caller: it hashes this precommitment and the nonce point into the
 * leaf binding it recomputes for each member record, and the parent relation
 * hashes its own precommitment and nonce point into the same binding, so the
 * two must agree. The returned `precommitment` is the one passed in.
 */
[[nodiscard]] Result<CircuitNormParentConstantsV4>
derive_circuit_norm_parent_constants_v4_from_precommitment(
    const NativeBulletproofCircuit &circuit,
    const CircuitPrecommitmentDigestV4 &precommitment,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding);

/**
 * Produce a hidden-commitment V4 proof.
 *
 * `secret_prover_seed` must be secret and uniformly unpredictable. The
 * synthetic randomness binds the complete ordered assignment and statement,
 * so one seed may be reused safely; an identical input tuple is deterministic.
 * Seed disclosure compromises witness-hiding randomness.
 */
[[nodiscard]] Result<CircuitZkNormArgPublicationV4>
prove_circuit_zk_norm_arg_v4(
    const NativeBulletproofCircuit &circuit,
    const BulletproofAssignmentData &assignment,
    const ScalarBytes &secret_prover_seed,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

/**
 * Produce a public-commitment V4 proof.
 *
 * `secret_prover_seed` has the same secret, uniformly unpredictable contract
 * as the hidden prover. Synthetic randomness binds the complete assignment,
 * ordered public points, and statement, so reuse is safe. The DLog nonce is
 * additionally hedged with the public precommitment, but seed disclosure
 * still compromises witness hiding.
 */
[[nodiscard]] Result<CircuitZkNormArgPublicationV4>
prove_circuit_zk_norm_arg_v4_with_public_commitments(
    const NativeBulletproofCircuit &circuit,
    const BulletproofAssignmentData &assignment,
    const ScalarBytes &secret_prover_seed,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

[[nodiscard]] Result<std::optional<PreparedCircuitZkNormArgV4>>
prepare_circuit_zk_norm_arg_v4(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgPublicationV4 &publication,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

[[nodiscard]] Result<std::optional<PreparedCircuitZkNormArgV4>>
prepare_circuit_zk_norm_arg_v4_with_public_commitments(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgPublicationV4 &publication,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

[[nodiscard]] Result<bool> verify_circuit_zk_norm_arg_v4(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgPublicationV4 &publication,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

[[nodiscard]] Result<bool>
verify_circuit_zk_norm_arg_v4_with_public_commitments(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgPublicationV4 &publication,
    std::span<const PointBytes> public_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

} // namespace purify::bppp::candidate
