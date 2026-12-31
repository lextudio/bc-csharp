namespace Org.BouncyCastle.Crypto.Bls;

using Org.BouncyCastle.Sharpen;
using ECCurve = Org.BouncyCastle.Math.EC.ECCurve;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/// <summary>Helper for aggregating BLS12-381 signatures and verifying aggregates.</summary>
/// <remarks>
/// Aggregation itself is suite-independent — it is just point addition in
/// G2. The aggregate-verify equation
/// <c>e(G1_gen, sig_agg) == prod_i e(pk_i, H(msg_i))</c>
/// collapses to a single multi-pairing check
/// <c>multiPair([(-G1_gen, sig_agg), (RK_1, H_1), ...]) == 1</c>,
/// where each <c>H_i</c> is a distinct hashed-message G2 point and
/// <c>RK_i</c> is the sum of all public keys that signed the corresponding
/// message — the "QK_set" aggregation from
/// draft-irtf-cfrg-bls-signature sec. 2.9. Each suite computes its own list
/// of hashed-message G2 points (BasicScheme: H(msg) with NUL DST;
/// MessageAugmentation: H(pk || msg) with AUG DST; ProofOfPossession:
/// H(msg) with POP DST) and then defers to <c>aggregateVerifyHashed</c>,
/// which performs the message-grouping plus a single final exponentiation
/// regardless of how many signers participated.
/// </remarks>
public partial class Bls12_381Aggregation {
	private Bls12_381Aggregation() {
	}

	/// <summary>Aggregate a list of BLS signatures by summing them in G2.</summary>
	/// <param name="signatures">one or more BLS signatures (G2 points). Must be non-empty.</param>
	/// <returns><c>sig_1 + sig_2 + ... + sig_n</c>.</returns>
	public static Bls12_381G2Point Aggregate(Bls12_381G2Point[] signatures) {
		if (signatures == null || signatures.Length == 0) {
			throw new System.ArgumentException("signatures must be non-empty");
		}
		for (int i = 0; i < signatures.Length; ++i) {
			if (signatures[i] == null) {
				throw new System.ArgumentException("signatures must not contain null");
			}
		}
		Bls12_381G2Point agg = signatures[0];
		for (int i = 1; i < signatures.Length; ++i) {
			agg = agg.Add(signatures[i]);
		}
		return agg;
	}

	/// <summary>
	/// Aggregate-verify with already-computed hashed-message G2 points. Each
	/// BLS signature suite preprocesses its messages differently
	/// (BasicScheme: just msg; MessageAugmentation: pk||msg; ProofOfPossession:
	/// just msg with POP DST) and supplies the resulting hashes here.
	/// </summary>
	/// <param name="pks">
	/// the signer public keys; assumed already validated by the
	///            caller (per-input <c>KeyValidate</c> per spec lines 7-9).
	///            This method handles the additional spec line 13 check on
	///            the aggregate <c>RK_i</c>.
	/// </param>
	/// <param name="hashedMsgs">the H(msg_i) G2 points, one per signer.</param>
	/// <param name="sigAgg">the aggregate signature.</param>
	/// <returns><c>true</c> iff the aggregate verifies.</returns>
	/// <remarks>
	/// <para>
	/// Implements draft-irtf-cfrg-bls-signature sec. 2.9 (CoreAggregateVerify),
	/// which requires inputs sharing an effective message to have their PKs
	/// aggregated into a single <c>RK_i</c> before pairing, and the aggregate
	/// to be <see cref="Bls12_381BasicScheme.KeyValidate">validated</see> (lines 12-13)
	/// when more than one PK contributed. See
	/// <c>groupAndCheckIdentity</c> for the rationale.
	/// </para><para>
	/// Verifies <c>multiPair([(-G1_gen, sig_agg), (RK_1, H_1), ...,
	/// (RK_l, H_l)]) == 1</c> where <c>H_i</c> ranges over the distinct
	/// hashed-message G2 points.</para>
	/// </remarks>
	internal static bool AggregateVerifyHashed(ECPoint[] pks, Bls12_381G2Point[] hashedMsgs, Bls12_381G2Point sigAgg) {
		if (sigAgg == null || sigAgg.IsInfinity) {
			return false;
		}
		if (!Bls12_381SubgroupCheck.IsInG2Subgroup(sigAgg)) {
			return false;
		}
		if (pks.Length != hashedMsgs.Length || pks.Length == 0) {
			return false;
		}
		// Group inputs by hashed-message and validate each multi-PK aggregate.
		// Returns null (=> verify INVALID) on the spec line 13 violation;
		// returns the grouped (RK_i, H_i) lists otherwise.
		object[] grouped = GroupAndCheckIdentity(pks, hashedMsgs);
		if (grouped == null) {
			return false;
		}
		ECPoint[] groupedPks = (ECPoint[])grouped[0];
		Bls12_381G2Point[] groupedHashes = (Bls12_381G2Point[])grouped[1];
		ECCurve curve = Bls12_381G1.CreateCurve();
		ECPoint negG1 = Bls12_381G1.GetGenerator(curve).Negate();
		ECPoint[] g1 = new ECPoint[groupedPks.Length + 1];
		Bls12_381G2Point[] g2 = new Bls12_381G2Point[groupedPks.Length + 1];
		g1[0] = negG1;
		g2[0] = sigAgg;
		for (int i = 0; i < groupedPks.Length; ++i) {
			g1[i + 1] = groupedPks[i];
			g2[i + 1] = groupedHashes[i];
		}
		return Fp12Element.One.Equals(Bls12_381Pairing.MultiPair(g1, g2));
	}

	/// <summary>
	/// Group <c>(pks, hashedMsgs)</c> pairs by hashed-message and apply the
	/// draft-irtf-cfrg-bls-signature sec. 2.9 line 13 check.
	/// </summary>
	/// <returns>
	/// a length-2 array <c>[ECPoint[] groupedPks,
	///         BLS12_381G2Point[] groupedHashes]</c> on success; <c>null</c>
	///         if any size-&gt;1 group aggregates to the identity.
	/// </returns>
	/// <remarks>
	/// <para>
	/// Two messages are equal iff their hash-to-curve outputs are equal
	/// (hash-to-curve is deterministic with a fixed DST), so grouping by
	/// <see cref="Bls12_381G2Point.Equals">hashedMsg</see> is equivalent to
	/// the spec's grouping by raw message <c>m_i</c>.
	/// </para><para>
	/// Why this exists. Skipping the grouping would let an attacker
	/// who controls a key pair <c>(sk_a, sk_b)</c> with <c>sk_b = r -
	/// sk_a</c> (so <c>pk_b = -pk_a</c>) register both with valid
	/// <see cref="Bls12_381ProofOfPossession.PopVerify">PoP proofs</see> — each
	/// popVerify checks the individual key, which is sound. The attacker
	/// then submits an aggregate over messages <c>(m, m, m_v)</c> from
	/// <c>(pk_a, pk_b, pk_v)</c>: in a flat multi-pairing the <c>m</c>-row
	/// contributions <c>e(pk_a, H(m)) * e(pk_b, H(m)) = e(pk_a + pk_b,
	/// H(m)) = e(O, H(m)) = 1</c> cancel, and the equation reduces to a plain
	/// single-signer check of <c>pk_v</c> over <c>m_v</c> — which
	/// verifies, even though the aggregate isn't faithfully attributable to
	/// <c>pk_a, pk_b</c> for message <c>m</c>. The spec's grouping +
	/// non-identity check on <c>RK_i = pk_a + pk_b</c> catches this.
	/// </para><para>
	/// For BasicScheme this is structurally moot: that suite's
	/// <c>aggregateVerify</c> rejects repeated messages upstream, so each
	/// group has size 1 here. For MessageAugmentation, the augmented
	/// messages <c>pk_i || msg_i</c> differ whenever the <c>pk_i</c>
	/// differ, so size-&gt;1 groups only arise from duplicate
	/// <c>(pk, msg)</c> rows where the aggregate <c>k * pk</c> is
	/// non-identity for any valid <c>pk</c>. The check is load-bearing
	/// for ProofOfPossession's <c>aggregateVerify</c> specifically.
	/// </para><para>
	/// KeyValidate on an aggregate of subgroup elements reduces to a
	/// non-identity check: subgroup membership is preserved by addition,
	/// and each input PK has already been validated by the calling scheme.</para>
	/// </remarks>
	private static object[] GroupAndCheckIdentity(ECPoint[] pks, Bls12_381G2Point[] hashedMsgs) {
		int n = pks.Length;
		Bls12_381G2Point[] groupHashes = new Bls12_381G2Point[n];
		ECPoint[] groupPkSums = new ECPoint[n];
		// Tracks |QK_set_i| > 1 to gate the spec line 12 conditional —
		// single-signer groups are never identity for any valid input PK,
		// so we only check the aggregate when something was added in.
		bool[] groupHasMultiple = new bool[n];
		int numGroups = 0;
		// O(n^2) linear-scan grouping. Cheap in practice because
		// BLS12_381G2Point.equals is a pair of Fp^2 BigInteger compares
		// and typical aggregate sizes are small; a hash-based map could be
		// substituted later if profiling shows this matters.
		for (int i = 0; i < n; ++i) {
			int existing = -1;
			for (int j = 0; j < numGroups; ++j) {
				if (groupHashes[j].Equals(hashedMsgs[i])) {
					existing = j;
					break;
				}
			}
			if (existing < 0) {
				groupHashes[numGroups] = hashedMsgs[i];
				groupPkSums[numGroups] = pks[i];
				numGroups++;
			}
			else {
				groupPkSums[existing] = groupPkSums[existing].Add(pks[i]);
				groupHasMultiple[existing] = true;
			}
		}
		for (int i = 0; i < numGroups; ++i) {
			if (groupHasMultiple[i] && groupPkSums[i].Normalize().IsInfinity) {
				return null;
			}
		}
		// Trim to actual group count for the caller's multi-pairing array build.
		ECPoint[] trimmedPks = new ECPoint[numGroups];
		Bls12_381G2Point[] trimmedHashes = new Bls12_381G2Point[numGroups];
		JavaSystem.Arraycopy(groupPkSums, 0, trimmedPks, 0, numGroups);
		JavaSystem.Arraycopy(groupHashes, 0, trimmedHashes, 0, numGroups);
		return new object[] { trimmedPks, trimmedHashes };
	}
}
