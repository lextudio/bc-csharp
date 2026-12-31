namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// BLC (Batched Line Commitment) for MQOM v2.1: Commit / Open / Eval.
/// Generic across all supported (base, ext) field combinations.
/// </summary>
/// <remarks>
/// <para>raw_i layout per leaf: <c>lseed[i] || PRG-bytes</c>, length
/// <c>byteSizeFieldBase(mqN) + byteSizeFieldExt(eta)</c>. The
/// Gray-code folding accumulator and the per-level folding planes operate on
/// the packed wire form of these bytes (addition over GF(p^k) is byte-wise
/// XOR irrespective of packing density).
///
/// </para><para>Instances are not thread-safe — they share scratch buffers with their
/// owning <see cref="MqomEngine"/>.</para>
/// </remarks>
internal sealed partial class Mqomblc {
	private readonly MqomParameters @params;

	private readonly MqomSymmetric sym;

	private readonly MqomTrees trees;

	private readonly int tau;

	private readonly int seedSize;

	private readonly int saltSize;

	private readonly int digestSize;

	private readonly int nbEvals;

	private readonly int nbEvalsLog;

	private readonly int mqN;

	private readonly int eta;

	private readonly int baseLog2;

	private readonly int extLog2;

	/// <summary>raw_i length in bytes (= byteSizeBase(n) + byteSizeExt(eta)).</summary>
	private readonly int rawLen;

	/// <summary>Bytes from PRG per leaf = rawLen - seedSize.</summary>
	private readonly int prgPerLeaf;

	/// <summary>Bytes carrying x part inside rawLen.</summary>
	private readonly int xBytes;

	/// <summary>Partial-delta-x length = byteSizeBase(n) - seedSize.</summary>
	private readonly int partialDeltaXLen;

	/// <summary>
	/// Length of one extension-field vector of mqN elements (mqN for K=GF(256), 2*mqN for K=GF(256^2)).
	/// </summary>
	private readonly int nExtBytes;

	/// <summary>Length of one extension-field vector of eta elements.</summary>
	private readonly int etaExtBytes;

	internal sealed partial class Key {
		internal byte[][][] node;

		internal byte[][][] lsCom;

		internal byte[][] partialDeltaX;
	}

	/*
	 * Scratch — kept as instance fields only where the contents are public
	 * (salt-derived, sig-derived, or hash outputs visible in the opening).
	 * All witness-derived buffers (raw / acc / folding / lseed / rseedBuf /
	 * delta / extTmpN / extTmpEta / accBase) are now allocated per call so
	 * secret material does not linger in the engine's heap state.
	 */
	private readonly byte[] scratchTweakedSalt1;

	// saltSize  (public salt-derived)
	private readonly byte[] scratchTweakedSalt2;

	// saltSize  (public salt-derived)
	private readonly byte[] scratchTreePrgSalt;

	// saltSize  (zero)
	private readonly byte[][] scratchHashLsCom;

	// [tau][digestSize]  (Hash6 output, public)
	private readonly byte[][] scratchLsComE;

	// [nbEvals][digestSize]  (leaf commitments, public)
	private readonly byte[][] scratchPath;

	// [nbEvalsLog][seedSize]  (sig sibling path, public)
	private readonly byte[] scratchComputed;

	// digestSize  (recomputed com1, verifier-side)
	internal Mqomblc(MqomSymmetric sym) {
		this.@params = sym.GetParameters();
		this.sym = sym;
		this.trees = new MqomTrees(sym);
		this.tau = @params.Tau;
		this.seedSize = @params.SeedSize;
		this.saltSize = @params.SaltSize;
		this.digestSize = @params.DigestSize;
		this.nbEvals = @params.NbEvals;
		this.nbEvalsLog = @params.NbEvalsLog;
		this.mqN = @params.MqN;
		this.eta = @params.Eta;
		this.baseLog2 = @params.BaseFieldLog2;
		this.extLog2 = @params.ExtFieldLog2;
		this.xBytes = @params.GetByteSizeFieldBase(mqN);
		int uBytes = @params.GetByteSizeFieldBase(eta * @params.Mu);
		// = byteSizeExt(eta)
		this.rawLen = xBytes + uBytes;
		this.prgPerLeaf = rawLen - seedSize;
		this.partialDeltaXLen = xBytes - seedSize;
		int extBytesPerElt = extLog2 / 8;
		this.nExtBytes = mqN * extBytesPerElt;
		this.etaExtBytes = eta * extBytesPerElt;
		this.scratchTweakedSalt1 = new byte[saltSize];
		this.scratchTweakedSalt2 = new byte[saltSize];
		this.scratchTreePrgSalt = new byte[saltSize];
		this.scratchHashLsCom = Arrays.New<byte>(tau, digestSize);
		this.scratchLsComE = Arrays.New<byte>(nbEvals, digestSize);
		this.scratchPath = Arrays.New<byte>(nbEvalsLog, seedSize);
		this.scratchComputed = new byte[digestSize];
	}

	internal void Commit(byte[] mseed, byte[] salt, byte[] xPacked, byte[] com1, Mqomblc.Key key, byte[][] x0Ext, byte[][] u0Ext, byte[][] u1Ext) {
		int fullTreeSize = @params.FullTreeSize;
		// Sensitive scratch — per-call so witness-derived material does not
		// outlive this commit() invocation.
		byte[] rseedBuf = new byte[tau * seedSize];
		byte[] delta = new byte[seedSize];
		byte[] raw = new byte[rawLen];
		byte[] acc = new byte[rawLen];
		byte[][] dataFolding = Arrays.New<byte>(nbEvalsLog, rawLen);
		byte[][] lseed = Arrays.New<byte>(nbEvals, seedSize);
		byte[] extTmpN = new byte[nExtBytes];
		byte[] extTmpEta = new byte[etaExtBytes];
		sym.Prg(scratchTreePrgSalt, 0, mseed, 0, tau * seedSize, rseedBuf, 0);
		JavaSystem.Arraycopy(xPacked, 0, delta, 0, seedSize);
		key.node = Arrays.New<byte>(tau, fullTreeSize + 1, seedSize);
		key.lsCom = Arrays.New<byte>(tau, nbEvals, digestSize);
		key.partialDeltaX = Arrays.New<byte>(tau, partialDeltaXLen);
		byte[][] hashLsCom = scratchHashLsCom;
		for (int e = 0; e < tau; e++) {
			trees.Expand(salt, rseedBuf, e * seedSize, delta, 0, e, key.node[e], lseed);
			sym.TweakSalt(salt, scratchTweakedSalt1, 0, e, 0);
			JavaSystem.Arraycopy(scratchTweakedSalt1, 0, scratchTweakedSalt2, 0, saltSize);
			scratchTweakedSalt2[0] = unchecked((byte)(scratchTweakedSalt2[0] ^ (0x01)));
			object commitCtx1 = sym.EncKeySched(scratchTweakedSalt1, 0);
			object commitCtx2 = sym.EncKeySched(scratchTweakedSalt2, 0);
			Zero(acc);
			for (int j = 0; j < nbEvalsLog; j++) {
				Zero(dataFolding[j]);
			}
			for (int i = 0; i < nbEvals; i++) {
				sym.SeedCommit(commitCtx1, commitCtx2, lseed[i], 0, key.lsCom[e][i], 0);
				// raw[i] = lseed[i] || PRG(...)
				JavaSystem.Arraycopy(lseed[i], 0, raw, 0, seedSize);
				sym.Prg(salt, e, lseed[i], 0, prgPerLeaf, raw, seedSize);
				for (int b = 0; b < rawLen; b++) {
					acc[b] ^= raw[b];
				}
				int gp = MqomField.GrayCodeBitPosition(i, nbEvals);
				for (int b = 0; b < rawLen; b++) {
					dataFolding[gp][b] ^= acc[b];
				}
			}
			// u1[e] = u_Acc. The u-part of acc is already in the packed K layout
			// since the in-memory and wire forms coincide for both K = GF(256)
			// and K = GF(256^2).
			JavaSystem.Arraycopy(acc, xBytes, u1Ext[e], 0, etaExtBytes);
			// x0[e] (in K^n) = sum_j (1<<j) * lift_to_K(parsedFolding[j])
			Zero(x0Ext[e]);
			for (int j = 0; j < nbEvalsLog; j++) {
				AddBaseScaledIntoExt(1 << j, dataFolding[j], 0, x0Ext[e], extTmpN);
			}
			// u0[e] (in K^eta) = sum_j (1<<j) * data_folding[j][xBytes..]
			Zero(u0Ext[e]);
			for (int j = 0; j < nbEvalsLog; j++) {
				AddExtScaledIntoExt(1 << j, dataFolding[j], xBytes, u0Ext[e], extTmpEta);
			}
			for (int b = 0; b < partialDeltaXLen; b++) {
				key.partialDeltaX[e][b] = (byte)(((sbyte)xPacked[seedSize + b] ^ (sbyte)acc[seedSize + b]) & 0xFF);
			}
			ShakeDigest xof = sym.NewXof();
			sym.XofUpdateTag(xof, 6);
			for (int i = 0; i < nbEvals; i++) {
				xof.BlockUpdate(key.lsCom[e][i], 0, digestSize);
			}
			sym.XofSqueeze(xof, hashLsCom[e], 0, digestSize);
		}
		ShakeDigest xof_1 = sym.NewXof();
		sym.XofUpdateTag(xof_1, 7);
		for (int e = 0; e < tau; e++) {
			xof_1.BlockUpdate(hashLsCom[e], 0, digestSize);
		}
		for (int e = 0; e < tau; e++) {
			xof_1.BlockUpdate(key.partialDeltaX[e], 0, partialDeltaXLen);
		}
		sym.XofSqueeze(xof_1, com1, 0, digestSize);
	}

	internal void Open(Mqomblc.Key key, int[] iStar, byte[] opening, int openingOff) {
		int pathBlockLen = nbEvalsLog * seedSize;
		int basePath = openingOff;
		int baseLsCom = openingOff + tau * pathBlockLen;
		int basePartial = baseLsCom + tau * digestSize;
		byte[][] path = scratchPath;
		for (int e = 0; e < tau; e++) {
			trees.Open(key.node[e], iStar[e], path);
			int pathOff = basePath + e * pathBlockLen;
			for (int j = 0; j < nbEvalsLog; j++) {
				JavaSystem.Arraycopy(path[j], 0, opening, pathOff + j * seedSize, seedSize);
			}
			JavaSystem.Arraycopy(key.lsCom[e][iStar[e]], 0, opening, baseLsCom + e * digestSize, digestSize);
			JavaSystem.Arraycopy(key.partialDeltaX[e], 0, opening, basePartial + e * partialDeltaXLen, partialDeltaXLen);
		}
	}

	internal bool Eval(byte[] salt, byte[] com1, byte[] opening, int openingOff, int[] iStar, byte[][] xEvalExt, byte[][] uEvalExt) {
		int pathBlockLen = nbEvalsLog * seedSize;
		int basePath = openingOff;
		int baseLsCom = openingOff + tau * pathBlockLen;
		int basePartial = baseLsCom + tau * digestSize;
		byte[][] hashLsCom = scratchHashLsCom;
		// Sensitive on the commit side; on this verifier side the same buffer
		// shape is derived from public sig + iStar (so the data here is
		// public). Allocating per-call anyway keeps the commit/verify code
		// symmetrical and avoids one path of memory-shape coupling.
		byte[][] lseed = Arrays.New<byte>(nbEvals, seedSize);
		byte[] raw = new byte[rawLen];
		byte[] acc = new byte[rawLen];
		byte[][] dataFolding = Arrays.New<byte>(nbEvalsLog, rawLen);
		byte[] accBase = new byte[xBytes];
		byte[] extTmpN = new byte[nExtBytes];
		byte[] extTmpEta = new byte[etaExtBytes];
		byte[][] lsComE = scratchLsComE;
		byte[][] path = scratchPath;
		for (int e = 0; e < tau; e++) {
			int pathOff = basePath + e * pathBlockLen;
			for (int j = 0; j < nbEvalsLog; j++) {
				JavaSystem.Arraycopy(opening, pathOff + j * seedSize, path[j], 0, seedSize);
			}
			trees.PartiallyExpand(salt, path, e, iStar[e], lseed);
			sym.TweakSalt(salt, scratchTweakedSalt1, 0, e, 0);
			JavaSystem.Arraycopy(scratchTweakedSalt1, 0, scratchTweakedSalt2, 0, saltSize);
			scratchTweakedSalt2[0] = unchecked((byte)(scratchTweakedSalt2[0] ^ (0x01)));
			object commitCtx1 = sym.EncKeySched(scratchTweakedSalt1, 0);
			object commitCtx2 = sym.EncKeySched(scratchTweakedSalt2, 0);
			Zero(acc);
			for (int j = 0; j < nbEvalsLog; j++) {
				Zero(dataFolding[j]);
			}
			for (int i = 0; i < nbEvals; i++) {
				sym.SeedCommit(commitCtx1, commitCtx2, lseed[i], 0, lsComE[i], 0);
				if (i == iStar[e]) {
					// Hidden leaf: take the committed digest from the opening
					// and treat raw as zero (lseed[i_star] = 0 already).
					JavaSystem.Arraycopy(opening, baseLsCom + e * digestSize, lsComE[i], 0, digestSize);
					Zero(raw);
				}
				else {
					JavaSystem.Arraycopy(lseed[i], 0, raw, 0, seedSize);
					sym.Prg(salt, e, lseed[i], 0, prgPerLeaf, raw, seedSize);
				}
				for (int b = 0; b < rawLen; b++) {
					acc[b] ^= raw[b];
				}
				int gp = MqomField.GrayCodeBitPosition(i, nbEvals);
				for (int b = 0; b < rawLen; b++) {
					dataFolding[gp][b] ^= acc[b];
				}
			}
			int r = MqomField.EvaluationPoint(iStar[e], extLog2);
			// x_eval[e] = sum_j (1<<j) * lift(data_folding[j]_x) + r * (acc_x XOR delta_x_verifier)
			Zero(xEvalExt[e]);
			for (int j = 0; j < nbEvalsLog; j++) {
				AddBaseScaledIntoExt(1 << j, dataFolding[j], 0, xEvalExt[e], extTmpN);
			}
			// accBase = acc_x XOR delta_x_verifier (first seedSize bytes zero, rest from partial_delta_x).
			for (int b = 0; b < seedSize; b++) {
				accBase[b] = acc[b];
			}
			for (int b = seedSize; b < xBytes; b++) {
				accBase[b] = (byte)(((sbyte)acc[b] ^ (sbyte)opening[basePartial + e * partialDeltaXLen + (b - seedSize)]) & 0xFF);
			}
			ExtBaseConstantVectMult(r, accBase, 0, extTmpN, 0, mqN);
			XorIntoExt(xEvalExt[e], extTmpN);
			// u_eval[e] = sum_j (1<<j) * data_folding[j]_u + r * acc_u
			Zero(uEvalExt[e]);
			for (int j = 0; j < nbEvalsLog; j++) {
				AddExtScaledIntoExt(1 << j, dataFolding[j], xBytes, uEvalExt[e], extTmpEta);
			}
			ExtConstantExtVectMult(r, acc, xBytes, extTmpEta, 0, eta);
			XorIntoExt(uEvalExt[e], extTmpEta);
			ShakeDigest xof = sym.NewXof();
			sym.XofUpdateTag(xof, 6);
			for (int i = 0; i < nbEvals; i++) {
				xof.BlockUpdate(lsComE[i], 0, digestSize);
			}
			sym.XofSqueeze(xof, hashLsCom[e], 0, digestSize);
		}
		ShakeDigest xof_1 = sym.NewXof();
		sym.XofUpdateTag(xof_1, 7);
		for (int e = 0; e < tau; e++) {
			xof_1.BlockUpdate(hashLsCom[e], 0, digestSize);
		}
		for (int e = 0; e < tau; e++) {
			xof_1.BlockUpdate(opening, basePartial + e * partialDeltaXLen, partialDeltaXLen);
		}
		byte[] computed = scratchComputed;
		sym.XofSqueeze(xof_1, computed, 0, digestSize);
		for (int i = 0; i < digestSize; i++) {
			if (computed[i] != com1[i]) {
				return false;
			}
		}
		return true;
	}

	/* ====================== helpers ====================== */
	private static void Zero(byte[] b) {
		for (int i = 0; i < b.Length; i++) {
			b[i] = 0;
		}
	}

	/// <summary>target ^= coef * lift(packedBase[off..]); writes through the caller-owned <c>tmp</c>.</summary>
	private void AddBaseScaledIntoExt(int coef, byte[] packed, int off, byte[] target, byte[] tmp) {
		if (extLog2 == 8) {
			MqomField.ExtBaseConstantVectMult_gf256(baseLog2, coef, packed, off, tmp, 0, mqN);
		}
		else {
			MqomField.ExtBaseConstantVectMult_gf256to2(baseLog2, coef, packed, off, tmp, 0, mqN);
		}
		for (int i = 0; i < nExtBytes; i++) {
			target[i] = (byte)(((sbyte)target[i] ^ (sbyte)tmp[i]) & 0xFF);
		}
	}

	/// <summary>
	/// target ^= coef * (extPacked from off, eta K-elements); writes through the caller-owned <c>tmp</c>.
	/// </summary>
	private void AddExtScaledIntoExt(int coef, byte[] extPacked, int off, byte[] target, byte[] tmp) {
		if (extLog2 == 8) {
			MqomField.Gf256ConstantVectMult(coef, extPacked, off, tmp, 0, eta);
		}
		else {
			MqomField.Gf256to2ConstantVectMult(coef, extPacked, off, tmp, 0, eta);
		}
		for (int i = 0; i < etaExtBytes; i++) {
			target[i] = (byte)(((sbyte)target[i] ^ (sbyte)tmp[i]) & 0xFF);
		}
	}

	private static void XorIntoExt(byte[] target, byte[] add) {
		for (int i = 0; i < target.Length; i++) {
			target[i] = (byte)(((sbyte)target[i] ^ (sbyte)add[i]) & 0xFF);
		}
	}

	private void ExtBaseConstantVectMult(int r, byte[] @base, int baseOff, byte[] @out, int outOff, int n) {
		if (extLog2 == 8) {
			MqomField.ExtBaseConstantVectMult_gf256(baseLog2, r, @base, baseOff, @out, outOff, n);
		}
		else {
			MqomField.ExtBaseConstantVectMult_gf256to2(baseLog2, r, @base, baseOff, @out, outOff, n);
		}
	}

	private void ExtConstantExtVectMult(int r, byte[] extPacked, int off, byte[] @out, int outOff, int n) {
		if (extLog2 == 8) {
			MqomField.Gf256ConstantVectMult(r, extPacked, off, @out, outOff, n);
		}
		else {
			MqomField.Gf256to2ConstantVectMult(r, extPacked, off, @out, outOff, n);
		}
	}
}
