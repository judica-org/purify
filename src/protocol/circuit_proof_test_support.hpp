// Copyright (c) 2026 Judica, Inc.
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#pragma once

#include "algebraic_circuit_proof.hpp"

namespace purify::bppp::candidate::test_support {

/**
 * Produce a public-commitment V4 proof whose transcript names different
 * public points from the ones its norm relation is about.
 *
 * `relation_commitments` are the circuit's true public outputs: the anchored
 * commitment and offset are built from them, so the norm argument holds.
 * `transcript_commitments` are hashed into the precommitment and are the
 * points the Schnorr proof opens, with `transcript_discrete_logs` as their
 * discrete logs. An honest prover uses one list for both.
 *
 * No native verifier accepts the result, because every native verifier
 * derives the anchored offset from the same points it hashes. Negative tests
 * use it to show that a recursive verifier binds the two together.
 *
 * This symbol exists only when Purify is built with its test suite.
 */
[[nodiscard]] Result<CircuitZkNormArgPublicationV4>
prove_circuit_zk_norm_arg_v4_with_split_public_commitments(
    const NativeBulletproofCircuit &circuit,
    const BulletproofAssignmentData &assignment,
    const ScalarBytes &secret_prover_seed,
    std::span<const PointBytes> relation_commitments,
    std::span<const PointBytes> transcript_commitments,
    std::span<const FieldElement> transcript_discrete_logs,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

/**
 * Replay a split proof the way the recursive leaf relation does: the
 * precommitment and Schnorr check use `transcript_commitments`, and the
 * anchored offset uses `relation_commitments`.
 *
 * This is not a verifier. It exists so a negative test can obtain the
 * prepared norm, and from it the reduction proof, that a recursive prover
 * would feed the leaf relation for a split proof.
 *
 * This symbol exists only when Purify is built with its test suite.
 */
[[nodiscard]] Result<std::optional<PreparedCircuitZkNormArgV4>>
prepare_circuit_zk_norm_arg_v4_with_split_public_commitments(
    const NativeBulletproofCircuit &circuit,
    const CircuitZkNormArgPublicationV4 &publication,
    std::span<const PointBytes> relation_commitments,
    std::span<const PointBytes> transcript_commitments,
    purify_secp_context *secp_context,
    std::span<const unsigned char> statement_binding,
    ExperimentalCircuitBackend *cache = nullptr);

} // namespace purify::bppp::candidate::test_support
