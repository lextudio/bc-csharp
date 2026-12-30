namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/*
 * Batched All-but-One Vector Commitment (BAVC) for FAEST v2.0.
 * <p>
 * A binary tree of {@code 2L-1} nodes is grown from a single root seed by an
 * AES-CTR PRG (see {@link FaestPrg}). The leaves are then committed via
 * {@code leaf_commit}; the per-repetition commitments are hashed together
 * with {@code H_1} to produce the BAVC root hash {@code h}.
 * <p>
 * {@link #open(Commitment, int[], FaestParameters)} produces a decommitment
 * that reveals all leaves except those indexed by {@code i_delta} (one per
 * repetition). {@link #reconstruct(byte[], int[], byte[], FaestParameters)}
 * recomputes {@code h} from the decommitment without ever learning the
 * challenged leaves &mdash; this is the all-but-one binding/hiding property.
 * <p>
 * Source of truth: {@code bavc.c}.
 */
internal sealed partial class Bavc {
	private Bavc() {
	}

	/* Output of {@link #commit}: root hash, root seed, per-leaf commitments and leaf seeds. */
	internal sealed partial class Commitment {
		internal readonly byte[] h;

		// lambda_bytes * 2
		internal readonly byte[] k;

		// root seed (= lambda_bytes view into the seed tree's node 0)
		internal readonly byte[] com;

		// L * com_size
		internal readonly byte[] sd;

		// L * lambda_bytes
		internal readonly byte[] nodes;

		// full 2L-1 tree (kept alive so k stays valid)
		internal Commitment(byte[] h, byte[] nodes, byte[] com, byte[] sd, int lambdaBytes) {
			this.h = h;
			this.nodes = nodes;
			this.k = new byte[lambdaBytes];
			JavaSystem.Arraycopy(nodes, 0, this.k, 0, lambdaBytes);
			this.com = com;
			this.sd = sd;
		}
	}

	/* Output of {@link #reconstruct}: re-derived root hash and per-leaf seeds for non-challenged leaves. */
	internal sealed partial class Reconstruction {
		internal readonly byte[] h;

		// lambda_bytes * 2
		internal readonly byte[] s;

		// (L - tau) * lambda_bytes
		internal Reconstruction(byte[] h, byte[] s) {
			this.h = h;
			this.s = s;
		}
	}

	internal static int ComSize(FaestParameters @params) {
		return @params.IsEm() ? 2 * @params.GetLambdaBytes() : 3 * @params.GetLambdaBytes();
	}

	/* {@code bavc_max_node_depth} in bavc.h. */
	internal static int MaxNodeDepth(int i, int tau1, int k) {
		return i < tau1 ? k : (k - 1);
	}

	/* {@code bavc_max_node_index} in bavc.h. */
	internal static int MaxNodeIndex(int i, int tau1, int k) {
		return 1 << MaxNodeDepth(i, tau1, k);
	}

	/* {@code BAVC.PosInTree} in bavc.c:79. */
	internal static int PosInTree(int i, int j, FaestParameters @params) {
		int L = @params.GetL();
		int tau = @params.GetTau();
		int tau1 = @params.GetTau1();
		int k = @params.GetK();
		int tmp = 1 << (k - 1);
		if (j < tmp) {
			return (L - 1) + tau * j + i;
		}
		int mask = tmp - 1;
		return (L - 1) + tau * tmp + tau1 * (j & mask) + i;
	}

	// ----- commit -----
	/* faest-ref: {@code bavc_commit}, bavc.c:196. */
	internal static Bavc.Commitment Commit(byte[] rootKey, byte[] iv, FaestParameters @params) {
		return @params.IsEm() ? CommitEm(rootKey, iv, @params) : CommitFaest(rootKey, iv, @params);
	}

	private static Bavc.Commitment CommitFaest(byte[] rootKey, byte[] iv, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int lambdaBytes = @params.GetLambdaBytes();
		int L = @params.GetL();
		int tau = @params.GetTau();
		int tau1 = @params.GetTau1();
		int k = @params.GetK();
		int comSize = 3 * lambdaBytes;
		byte[] nodes = GenerateSeeds(rootKey, iv, @params);
		// H_0 over IV, then finalize for incremental squeeze.
		RandomOracle uhashCtx = new RandomOracle(lambda);
		uhashCtx.Absorb(iv);
		uhashCtx.AbsorbByte(RandomOracle.DOMAIN_H0);
		// H_1 over all per-repetition h_i.
		RandomOracle h1ComCtx = new RandomOracle(lambda);
		byte[] com = new byte[L * comSize];
		byte[] sd = new byte[L * lambdaBytes];
		byte[] uhash = new byte[3 * lambdaBytes];
		byte[] hi = new byte[2 * lambdaBytes];
		int offset = 0;
		for (int i = 0; i < tau; ++i) {
			uhashCtx.Squeeze(uhash, 0, 3 * lambdaBytes);
			RandomOracle h1Ctx = new RandomOracle(lambda);
			int Ni = MaxNodeIndex(i, tau1, k);
			for (int j = 0; j < Ni; ++j, ++offset) {
				int alpha = PosInTree(i, j, @params);
				FaestLeafCommit(sd, offset * lambdaBytes, com, offset * comSize, nodes, alpha * lambdaBytes, iv, i + L - 1, uhash, 0, lambda);
				h1Ctx.Absorb(com, offset * comSize, comSize);
			}
			h1Ctx.AbsorbByte(RandomOracle.DOMAIN_H1);
			h1Ctx.Squeeze(hi, 0, 2 * lambdaBytes);
			h1ComCtx.Absorb(hi);
		}
		byte[] h = new byte[2 * lambdaBytes];
		h1ComCtx.AbsorbByte(RandomOracle.DOMAIN_H1);
		h1ComCtx.Squeeze(h, 0, 2 * lambdaBytes);
		return new Bavc.Commitment(h, nodes, com, sd, lambdaBytes);
	}

	private static Bavc.Commitment CommitEm(byte[] rootKey, byte[] iv, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int lambdaBytes = @params.GetLambdaBytes();
		int L = @params.GetL();
		int tau = @params.GetTau();
		int tau1 = @params.GetTau1();
		int k = @params.GetK();
		int comSize = 2 * lambdaBytes;
		byte[] nodes = GenerateSeeds(rootKey, iv, @params);
		RandomOracle h1ComCtx = new RandomOracle(lambda);
		byte[] com = new byte[L * comSize];
		byte[] sd = new byte[L * lambdaBytes];
		byte[] hi = new byte[2 * lambdaBytes];
		int offset = 0;
		for (int i = 0; i < tau; ++i) {
			RandomOracle h1Ctx = new RandomOracle(lambda);
			int Ni = MaxNodeIndex(i, tau1, k);
			for (int j = 0; j < Ni; ++j, ++offset) {
				int alpha = PosInTree(i, j, @params);
				FaestEmLeafCommit(sd, offset * lambdaBytes, com, offset * comSize, nodes, alpha * lambdaBytes, iv, i + L - 1, lambda);
				h1Ctx.Absorb(com, offset * comSize, comSize);
			}
			h1Ctx.AbsorbByte(RandomOracle.DOMAIN_H1);
			h1Ctx.Squeeze(hi, 0, 2 * lambdaBytes);
			h1ComCtx.Absorb(hi);
		}
		byte[] h = new byte[2 * lambdaBytes];
		h1ComCtx.AbsorbByte(RandomOracle.DOMAIN_H1);
		h1ComCtx.Squeeze(h, 0, 2 * lambdaBytes);
		return new Bavc.Commitment(h, nodes, com, sd, lambdaBytes);
	}

	/* Allocate the 2L-1 tree and expand from the root. faest-ref: {@code generate_seeds}, bavc.c:36. */
	private static byte[] GenerateSeeds(byte[] rootSeed, byte[] iv, FaestParameters @params) {
		int lambdaBytes = @params.GetLambdaBytes();
		int L = @params.GetL();
		byte[] nodes = new byte[(2 * L - 1) * lambdaBytes];
		JavaSystem.Arraycopy(rootSeed, 0, nodes, 0, lambdaBytes);
		ExpandSeeds(nodes, iv, @params);
		return nodes;
	}

	/* Walk each internal node and PRG into its two children. faest-ref: {@code expand_seeds}, bavc.c:26. */
	private static void ExpandSeeds(byte[] nodes, byte[] iv, FaestParameters @params) {
		int lambdaBytes = @params.GetLambdaBytes();
		int L = @params.GetL();
		int lambda = @params.GetLambda();
		for (int alpha = 0; alpha < L - 1; ++alpha) {
			FaestPrg.Prg(nodes, alpha * lambdaBytes, iv, 0, alpha, lambda, nodes, (2 * alpha + 1) * lambdaBytes, lambdaBytes * 2);
		}
	}

	/* faest-ref: {@code faest_leaf_commit}, bavc.c:48. */
	private static void FaestLeafCommit(byte[] sd, int sdOff, byte[] com, int comOff, byte[] key, int keyOff, byte[] iv, long tweak, byte[] uhash, int uhashOff, int lambda) {
		int lambdaBytes = lambda / 8;
		byte[] buffer = new byte[lambdaBytes * 4];
		FaestPrg.Prg(key, keyOff, iv, 0, tweak, lambda, buffer, 0, lambdaBytes * 4);
		UniversalHashing.LeafHash(com, comOff, uhash, uhashOff, buffer, 0, lambda);
		JavaSystem.Arraycopy(buffer, 0, sd, sdOff, lambdaBytes);
	}

	/* faest-ref: {@code faest_em_leaf_commit}, bavc.c:59. */
	private static void FaestEmLeafCommit(byte[] sd, int sdOff, byte[] com, int comOff, byte[] key, int keyOff, byte[] iv, long tweak, int lambda) {
		int lambdaBytes = lambda / 8;
		JavaSystem.Arraycopy(key, keyOff, sd, sdOff, lambdaBytes);
		FaestPrg.Prg(key, keyOff, iv, 0, tweak, lambda, com, comOff, lambdaBytes * 2);
	}

	// ----- open -----
	/*
	 * Produce a decommitment for the challenge indices {@code iDelta} (one per
	 * repetition, value &lt; {@code maxNodeIndex(i, tau1, k)}). Returns {@code null}
	 * if the number of co-path seeds needed exceeds {@code T_open} &mdash; the
	 * caller is expected to retry with a different challenge in that case.
	 * faest-ref: {@code bavc_open}, bavc.c:205.
	 * <p>
	 * <b>Constant-time note.</b> This method is deliberately <i>not</i> oblivious to
	 * {@code iDelta} (the hidden leaf index &Delta;): it branches on &Delta; via
	 * {@link #posInTree}, uses &Delta;-derived write indices in {@link #ptrSetBit},
	 * climbs a &Delta;-dependent number of ancestors, returns early on a
	 * &Delta;-derived node count, and reads {@code vc.com} at a &Delta;-scaled offset.
	 * That is safe here rather than a key-timing channel, because &Delta; is
	 * <i>public in the finished signature</i>: it is
	 * {@code decodeAllChall3(chall_3)}, {@code chall_3} is itself a field of the
	 * signature, and the {@code decom} returned here encodes &Delta;'s co-path
	 * directly. So the access pattern reveals only a value any verifier can already
	 * read off the signature. Note also what is <i>not</i> touched: this method never
	 * reads the hidden seed {@code sd[}&Delta;{@code ]}, and neither the witness nor
	 * the private key influences its control flow &mdash; those surfaces are
	 * constant-time by design (computed S-box, masked field operations,
	 * data-oblivious constraint prover).
	 * <p>
	 * The same applies to the verify-side {@code reconstruct} path below, where
	 * &Delta; is public by construction. Making this method &Delta;-oblivious would be
	 * defence-in-depth only, and is worthwhile solely under a strict "no
	 * secret-dependent memory access, even on values that become public in
	 * hindsight" policy. Tracked as audit finding F20 (LOW).
	 */
	internal static byte[] Open(Bavc.Commitment vc, int[] iDelta, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int lambdaBytes = lambda / 8;
		int L = @params.GetL();
		int tau = @params.GetTau();
		int tau1 = @params.GetTau1();
		int k = @params.GetK();
		int tOpen = @params.GetTOpen();
		int comSize = ComSize(@params);
		int decomLen = comSize * tau + tOpen * lambdaBytes;
		byte[] decom = new byte[decomLen];
		byte[] s = new byte[(2 * L - 1 + 7) >>> 3];
		int nh = 0;
		for (int i = 0; i < tau; ++i) {
			int alpha = PosInTree(i, iDelta[i], @params);
			PtrSetBit(s, alpha, 1);
			++nh;
			while (alpha > 0 && PtrGetBit(s, (alpha - 1) / 2) == 0) {
				alpha = (alpha - 1) / 2;
				PtrSetBit(s, alpha, 1);
				++nh;
			}
		}
		if (nh - 2 * tau + 1 > tOpen) {
			return null;
		}
		// Copy each challenged leaf's commitment into the head of the decommitment.
		int comReadOff = 0;
		int decomWriteOff = 0;
		for (int i = 0; i < tau; ++i) {
			JavaSystem.Arraycopy(vc.com, comReadOff + iDelta[i] * comSize, decom, decomWriteOff, comSize);
			comReadOff += MaxNodeIndex(i, tau1, k) * comSize;
			decomWriteOff += comSize;
		}
		// Walk the internal nodes top-down, emitting the seeds of the
		// co-path siblings (the ones whose subtree contains no challenged leaf).
		for (int i = L - 2; i >= 0; --i) {
			int leftSet = PtrGetBit(s, 2 * i + 1);
			int rightSet = PtrGetBit(s, 2 * i + 2);
			PtrSetBit(s, i, leftSet | rightSet);
			if ((leftSet ^ rightSet) == 1) {
				int alpha = 2 * i + 1 + leftSet;
				JavaSystem.Arraycopy(vc.nodes, alpha * lambdaBytes, decom, decomWriteOff, lambdaBytes);
				decomWriteOff += lambdaBytes;
			}
		}
		// Remaining bytes are zero-initialised by Java default.
		return decom;
	}

	// ----- reconstruct -----
	/*
	 * Inverse of {@link #open}: given a decommitment and the challenge indices,
	 * recompute the BAVC root hash {@code h} plus the seeds of every non-
	 * challenged leaf. Returns {@code null} if the decommitment is malformed
	 * (too few co-path seeds, or non-zero padding after the genuine seeds).
	 * faest-ref: {@code bavc_reconstruct}, bavc.c:432.
	 */
	internal static Bavc.Reconstruction Reconstruct(byte[] decom, int[] iDelta, byte[] iv, FaestParameters @params) {
		return @params.IsEm() ? ReconstructEm(decom, iDelta, iv, @params) : ReconstructFaest(decom, iDelta, iv, @params);
	}

	private static Bavc.Reconstruction ReconstructFaest(byte[] decom, int[] iDelta, byte[] iv, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int lambdaBytes = lambda / 8;
		int L = @params.GetL();
		int tau = @params.GetTau();
		int tau1 = @params.GetTau1();
		int k = @params.GetK();
		int comSize = 3 * lambdaBytes;
		byte[] s = new byte[(2 * L - 1 + 7) >>> 3];
		byte[] keys = new byte[(2 * L - 1) * lambdaBytes];
		if (!ReconstructKeys(s, keys, decom, iDelta, iv, @params, comSize)) {
			return null;
		}
		RandomOracle uhashCtx = new RandomOracle(lambda);
		uhashCtx.Absorb(iv);
		uhashCtx.AbsorbByte(RandomOracle.DOMAIN_H0);
		RandomOracle h1ComCtx = new RandomOracle(lambda);
		byte[] uhash = new byte[3 * lambdaBytes];
		byte[] com = new byte[comSize];
		byte[] hi = new byte[2 * lambdaBytes];
		byte[] reconSd = new byte[(L - tau) * lambdaBytes];
		int sdOffset = 0;
		for (int i = 0; i < tau; ++i) {
			uhashCtx.Squeeze(uhash, 0, 3 * lambdaBytes);
			RandomOracle h1Ctx = new RandomOracle(lambda);
			int Ni = MaxNodeIndex(i, tau1, k);
			for (int j = 0; j < Ni; ++j) {
				int alpha = PosInTree(i, j, @params);
				if (PtrGetBit(s, alpha) == 1) {
					h1Ctx.Absorb(decom, i * comSize, comSize);
				}
				else {
					FaestLeafCommit(reconSd, sdOffset * lambdaBytes, com, 0, keys, alpha * lambdaBytes, iv, i + L - 1, uhash, 0, lambda);
					++sdOffset;
					h1Ctx.Absorb(com, 0, comSize);
				}
			}
			h1Ctx.AbsorbByte(RandomOracle.DOMAIN_H1);
			h1Ctx.Squeeze(hi, 0, 2 * lambdaBytes);
			h1ComCtx.Absorb(hi);
		}
		byte[] h = new byte[2 * lambdaBytes];
		h1ComCtx.AbsorbByte(RandomOracle.DOMAIN_H1);
		h1ComCtx.Squeeze(h, 0, 2 * lambdaBytes);
		return new Bavc.Reconstruction(h, reconSd);
	}

	private static Bavc.Reconstruction ReconstructEm(byte[] decom, int[] iDelta, byte[] iv, FaestParameters @params) {
		int lambda = @params.GetLambda();
		int lambdaBytes = lambda / 8;
		int L = @params.GetL();
		int tau = @params.GetTau();
		int tau1 = @params.GetTau1();
		int k = @params.GetK();
		int comSize = 2 * lambdaBytes;
		byte[] s = new byte[(2 * L - 1 + 7) >>> 3];
		byte[] keys = new byte[(2 * L - 1) * lambdaBytes];
		if (!ReconstructKeys(s, keys, decom, iDelta, iv, @params, comSize)) {
			return null;
		}
		RandomOracle h1ComCtx = new RandomOracle(lambda);
		byte[] com = new byte[comSize];
		byte[] hi = new byte[2 * lambdaBytes];
		byte[] reconSd = new byte[(L - tau) * lambdaBytes];
		int sdOffset = 0;
		for (int i = 0; i < tau; ++i) {
			RandomOracle h1Ctx = new RandomOracle(lambda);
			int Ni = MaxNodeIndex(i, tau1, k);
			for (int j = 0; j < Ni; ++j) {
				int alpha = PosInTree(i, j, @params);
				if (PtrGetBit(s, alpha) == 1) {
					h1Ctx.Absorb(decom, i * comSize, comSize);
				}
				else {
					FaestEmLeafCommit(reconSd, sdOffset * lambdaBytes, com, 0, keys, alpha * lambdaBytes, iv, i + L - 1, lambda);
					++sdOffset;
					h1Ctx.Absorb(com, 0, comSize);
				}
			}
			h1Ctx.AbsorbByte(RandomOracle.DOMAIN_H1);
			h1Ctx.Squeeze(hi, 0, 2 * lambdaBytes);
			h1ComCtx.Absorb(hi);
		}
		byte[] h = new byte[2 * lambdaBytes];
		h1ComCtx.AbsorbByte(RandomOracle.DOMAIN_H1);
		h1ComCtx.Squeeze(h, 0, 2 * lambdaBytes);
		return new Bavc.Reconstruction(h, reconSd);
	}

	/*
	 * Rebuild the seed tree from the co-path seeds in {@code decom} and the
	 * challenge indices. Returns false on malformed input. faest-ref:
	 * {@code reconstruct_keys}, bavc.c:265.
	 */
	private static bool ReconstructKeys(byte[] s, byte[] keys, byte[] decom, int[] iDelta, byte[] iv, FaestParameters @params, int comSize) {
		int lambda = @params.GetLambda();
		int lambdaBytes = lambda / 8;
		int L = @params.GetL();
		int tau = @params.GetTau();
		int tOpen = @params.GetTOpen();
		int seedsOff = tau * comSize;
		int end = seedsOff + tOpen * lambdaBytes;
		for (int i = 0; i < tau; ++i) {
			int alpha = PosInTree(i, iDelta[i], @params);
			PtrSetBit(s, alpha, 1);
		}
		for (int i = L - 2; i >= 0; --i) {
			int leftSet = PtrGetBit(s, 2 * i + 1);
			int rightSet = PtrGetBit(s, 2 * i + 2);
			PtrSetBit(s, i, leftSet | rightSet);
			if ((leftSet ^ rightSet) == 1) {
				if (seedsOff == end) {
					return false;
					// not enough seeds supplied
				}
				int alpha = 2 * i + 1 + leftSet;
				JavaSystem.Arraycopy(decom, seedsOff, keys, alpha * lambdaBytes, lambdaBytes);
				seedsOff += lambdaBytes;
			}
		}
		// Tail must be zero-padded.
		for (int p = seedsOff; p < end; ++p) {
			if (decom[p] != 0) {
				return false;
			}
		}
		// Expand unmarked internal nodes downward (the challenged path stays unknown).
		for (int i = 0; i != L - 1; ++i) {
			if (PtrGetBit(s, i) == 0) {
				FaestPrg.Prg(keys, i * lambdaBytes, iv, 0, i, lambda, keys, (2 * i + 1) * lambdaBytes, 2 * lambdaBytes);
			}
		}
		return true;
	}

	// ----- bit-array helpers (ptr_get_bit / ptr_set_bit in utils.h) -----
	private static int PtrGetBit(byte[] s, int index) {
		return ((sbyte)s[index >>> 3] >>> (index & 7)) & 1;
	}

	private static void PtrSetBit(byte[] s, int index, int value) {
		int byteIdx = index >>> 3;
		int bit = index & 7;
		s[byteIdx] = (byte)(((sbyte)s[byteIdx] & ~(1 << bit)) | ((value & 1) << bit));
	}
}
