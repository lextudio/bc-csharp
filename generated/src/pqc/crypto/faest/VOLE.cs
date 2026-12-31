namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>VOLE-in-the-Head construction for FAEST v2.0.</summary>
/// <remarks>
/// <para>
/// Sits on top of <see cref="Bavc"/>: each repetition's BAVC leaves are converted
/// into a row-wise VOLE correlation via the <c>convertToVole</c> kernel.
/// <c>commit</c> returns the prover-side (<c>u</c>, <c>v</c>, <c>c</c>);
/// <c>reconstruct</c> returns the verifier-side (<c>q</c>) given a BAVC
/// decommitment, the published correction <c>c</c>, and the decoded
/// challenge indices <c>iDelta</c>.
/// </para><para>
/// VOLE relation: for the <c>r</c>-th row of the resulting matrix,
/// <c>q[r] == v[r] ^ delta[r] * u</c> where <c>delta[r]</c> is the
/// concatenated bit of the challenge across repetitions. Repetition 0
/// contributes its rows unmasked (delta-bit applied as 0 by convention);
/// subsequent repetitions XOR-mask <c>c[i-1]</c> into <c>q[r]</c>.
/// </para><para>
/// Source of truth: <c>vole.c</c>.</para>
/// </remarks>
internal sealed partial class Vole {
	/// <summary>
	/// Tweak offset (high bit) used to disambiguate VOLE-related PRG calls from
	/// BAVC tree-expansion calls. faest-ref: <c>vole.c:17</c>.
	/// </summary>
	private const long TWEAK_OFFSET = 0x80000000L;

	private Vole() {
	}

	/// <summary>Output of <c>commit</c>.</summary>
	internal sealed partial class Commit {
		internal readonly Bavc.Commitment bavc;

		internal readonly byte[] c;

		// (tau - 1) * ellhatBytes
		internal readonly byte[] u;

		// ellhatBytes
		internal readonly byte[][] v;

		// lambda rows of ellhatBytes
		internal Commit(Bavc.Commitment bavc, byte[] c, byte[] u, byte[][] v) {
			this.bavc = bavc;
			this.c = c;
			this.u = u;
			this.v = v;
		}
	}

	/// <summary>Output of <c>reconstruct</c>.</summary>
	internal sealed partial class Reconstruct {
		internal readonly byte[] com;

		// 2 * lambdaBytes (BAVC root hash, re-derived)
		internal readonly byte[][] q;

		// lambda rows of ellhatBytes
		internal Reconstruct(byte[] com, byte[][] q) {
			this.com = com;
			this.q = q;
		}
	}

	/// <summary>faest-ref: <c>vole_commit</c>, vole.c:68.</summary>
	internal static Vole.Commit DoCommit(byte[] rootKey, byte[] iv, int ellhat, FaestParameters @params) {
		int lambda = @params.Lambda;
		int lambdaBytes = @params.LambdaBytes;
		int ellhatBytes = (ellhat + 7) >>> 3;
		int tau = @params.Tau;
		int tau1 = @params.Tau1;
		int k = @params.K;
		Bavc.Commitment bavc = Bavc.Commit(rootKey, iv, @params);
		byte[][] v = Arrays.New<byte>(lambda, ellhatBytes);
		byte[] ui = new byte[tau * ellhatBytes];
		int vIdx = 0;
		int sdIOff = 0;
		for (int i = 0; i < tau; ++i) {
			int depth = ConvertToVole(iv, bavc.sd, sdIOff, false, i, ellhatBytes, ui, i * ellhatBytes, v, vIdx, @params);
			vIdx += depth;
			int Ni = Bavc.MaxNodeIndex(i, tau1, k);
			sdIOff += lambdaBytes * Ni;
		}
		// zero-pad rows up to lambda. byte[lambda][ellhatBytes] is already zero-init,
		// but for paranoid clarity:
		for (; vIdx != lambda; ++vIdx) {
			for (int b = 0; b < ellhatBytes; b++) {
				v[vIdx][b] = 0;
			}
		}
		byte[] u = new byte[ellhatBytes];
		JavaSystem.Arraycopy(ui, 0, u, 0, ellhatBytes);
		byte[] c = new byte[(tau - 1) * ellhatBytes];
		for (int i = 1; i < tau; i++) {
			for (int b = 0; b < ellhatBytes; b++) {
				c[(i - 1) * ellhatBytes + b] = (byte)((sbyte)u[b] ^ (sbyte)ui[i * ellhatBytes + b]);
			}
		}
		return new Vole.Commit(bavc, c, u, v);
	}

	/// <summary>Verifier-side reconstruction. faest-ref: <c>vole_reconstruct</c>, vole.c:105.</summary>
	/// <remarks>Returns <c>null</c> if BAVC reconstruction fails (malformed decommitment).</remarks>
	internal static Vole.Reconstruct DoReconstruct(byte[] decom, int[] iDelta, byte[] iv, byte[] c, int ellhat, FaestParameters @params) {
		int lambda = @params.Lambda;
		int lambdaBytes = @params.LambdaBytes;
		int ellhatBytes = (ellhat + 7) >>> 3;
		int tau = @params.Tau;
		int tau1 = @params.Tau1;
		int k = @params.K;
		Bavc.Reconstruction bavcRec = Bavc.Reconstruct(decom, iDelta, iv, @params);
		if (bavcRec == null) {
			return null;
		}
		byte[] sd = new byte[(1 << k) * lambdaBytes];
		byte[][] qtmp = Arrays.New<byte>(FaestParameters.MaxLambda, ellhatBytes);
		byte[][] q = Arrays.New<byte>(lambda, ellhatBytes);
		int qIdx = 0;
		int sdIOff = 0;
		for (int i = 0; i < tau; ++i) {
			int Ni = Bavc.MaxNodeIndex(i, tau1, k);
			// Permute the bavcRec.s seeds back into the (j XOR i_delta[i]) slot of sd,
			// skipping the challenged leaf. faest-ref: vole.c:141-148.
			for (int j = 0; j < Ni; ++j) {
				if (j < iDelta[i]) {
					JavaSystem.Arraycopy(bavcRec.s, sdIOff + lambdaBytes * j, sd, (j ^ iDelta[i]) * lambdaBytes, lambdaBytes);
				}
				else if (j == iDelta[i]) {
					// skip — this seed was challenged and is not in the reconstruction
					continue;
				}
				else {
					JavaSystem.Arraycopy(bavcRec.s, sdIOff + lambdaBytes * (j - 1), sd, (j ^ iDelta[i]) * lambdaBytes, lambdaBytes);
				}
			}
			int ki = ConvertToVole(iv, sd, 0, true, i, ellhatBytes, null, 0, qtmp, 0, @params);
			if (i == 0) {
				for (int d = 0; d < ki; ++d, ++qIdx) {
					JavaSystem.Arraycopy(qtmp[d], 0, q[qIdx], 0, ellhatBytes);
				}
			}
			else {
				int cOff = (i - 1) * ellhatBytes;
				for (int d = 0; d < ki; ++d, ++qIdx) {
					int maskBit = (iDelta[i] >>> d) & 1;
					byte mask = (byte)(-(maskBit));
					for (int b = 0; b < ellhatBytes; b++) {
						q[qIdx][b] = (byte)((sbyte)qtmp[d][b] ^ ((sbyte)c[cOff + b] & (sbyte)mask));
					}
				}
			}
			sdIOff += lambdaBytes * (Ni - 1);
		}
		for (; qIdx != lambda; ++qIdx) {
			for (int b = 0; b < ellhatBytes; b++) {
				q[qIdx][b] = 0;
			}
		}
		return new Vole.Reconstruct(bavcRec.h, q);
	}

	/// <summary>
	/// Convert one repetition's BAVC leaves into a VOLE row-block. The number
	/// of rows produced is the repetition's depth; the optional <c>u</c>
	/// output is the "all-leaves-XOR" row, only populated when
	/// <c>sd0_bot</c> is false (i.e. seed 0 is known — the prover side).
	/// Returns the depth, which is also the number of rows written into
	/// <c>v[vOff..]</c>. faest-ref: <c>ConvertToVole</c>, vole.c:23.
	/// </summary>
	/// <param name="sd0Bot">
	/// <c>true</c> during verify-side reconstruction:
	///                        the leaf at position 0 of <c>sd</c> is unknown
	///                        (<c>_|_</c>) and should NOT be PRG-expanded.
	/// </param>
	/// <param name="vOff">starting row index in the <c>v</c> matrix.</param>
	internal static int ConvertToVole(byte[] iv, byte[] sd, int sdOff, bool sd0Bot, int i, int outLenBytes, byte[] u, int uOff, byte[][] v, int vOff, FaestParameters @params) {
		int lambda = @params.Lambda;
		int tau1 = @params.Tau1;
		int k = @params.K;
		int numInstances = Bavc.MaxNodeIndex(i, tau1, k);
		int lambdaBytes = lambda / 8;
		int depth = Bavc.MaxNodeDepth(i, tau1, k);
		// Two-row ring buffer over the per-instance PRG outputs. We only ever
		// need rows j and j+1 simultaneously, so allocating 2*numInstances
		// matches the C version's memory pattern.
		byte[][] r = Arrays.New<byte>(2 * numInstances, outLenBytes);
		// C version does memset(v, 0, depth*outLenBytes) here. In commit() the
		// v rows are already zero-initialised by Java, but reconstruct() reuses
		// qtmp across repetitions, so the zeroing is mandatory.
		for (int j = 0; j < depth; j++) {
			byte[] vRow = v[vOff + j];
			for (int b = 0; b < outLenBytes; b++) {
				vRow[b] = 0;
			}
		}
		long tweak = ((long)i) ^ TWEAK_OFFSET;
		// Row 0: PRG each seed (except slot 0 in verify mode where it's _|_).
		if (!sd0Bot) {
			FaestPrg.Prg(sd, sdOff, iv, 0, tweak, lambda, r[0], 0, outLenBytes);
		}
		for (int j = 1; j < numInstances; ++j) {
			FaestPrg.Prg(sd, sdOff + lambdaBytes * j, iv, 0, tweak, lambda, r[j], 0, outLenBytes);
		}
		// Walk the GGM tree: row j+1 = pairwise XOR of row j; v[j] = XOR of right children.
		for (int j = 0; j < depth; j++) {
			int rowReadBase = (j & 1) * numInstances;
			int rowWriteBase = ((j + 1) & 1) * numInstances;
			int depthloop = numInstances >>> (j + 1);
			for (int idx = 0; idx < depthloop; idx++) {
				byte[] left = r[rowReadBase + 2 * idx];
				byte[] right = r[rowReadBase + 2 * idx + 1];
				byte[] vRow = v[vOff + j];
				byte[] next = r[rowWriteBase + idx];
				for (int b = 0; b < outLenBytes; b++) {
					vRow[b] = (byte)((sbyte)vRow[b] ^ (sbyte)right[b]);
					next[b] = (byte)((sbyte)left[b] ^ (sbyte)right[b]);
				}
			}
		}
		// Final row holds the prover-side u value, if we had access to seed 0.
		if (!sd0Bot && u != null) {
			int finalRowBase = (depth & 1) * numInstances;
			JavaSystem.Arraycopy(r[finalRowBase], 0, u, uOff, outLenBytes);
		}
		return depth;
	}
}
