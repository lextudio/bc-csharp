namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/*
 * MQOM v2.1 top-level engine. Generic across all 48 parameter sets:
 * key generation, signing, and verification. Pick the parameter set via
 * {@link #getInstance(MQOMParameters)}.
 */
internal sealed partial class MqomEngine {
	private readonly MqomParameters @params;

	private readonly MqomSymmetric sym;

	private readonly Mqomblc blc;

	private readonly MqomPiop piop;

	private readonly int seedSize;

	private readonly int saltSize;

	private readonly int digestSize;

	private readonly int tau;

	private readonly int nbEvalsLog;

	private readonly int w;

	private readonly int mqN;

	private readonly int eta;

	private readonly int extBytesPerElt;

	private readonly int extLog2;

	private readonly int pkSize;

	private readonly int skSize;

	private readonly int sigSize;

	/*
	 * Scratch — only buffers holding *public* values are kept as instance
	 * fields. The sign-side witness shares (x0/u0/u1/alpha0/alpha1), the
	 * unpacked witness (xPacked), and the sk-derived mseedEq are allocated
	 * per call so secret material does not linger in the engine's heap state.
	 */
	private readonly byte[] scratchMsgHash;

	// digestSize  (Hash2 output)
	private readonly byte[] scratchCom1;

	// digestSize  (becomes sig)
	private readonly byte[] scratchCom2;

	// digestSize  (becomes sig)
	private readonly byte[] scratchHash;

	// digestSize  (Hash4 output)
	private readonly int[] scratchIStar;

	// tau         (verifier challenge)
	private readonly byte[] scratchTmp;

	// tau*2 + 2   (Hash5 output)
	private MqomEngine(MqomParameters @params) {
		this.@params = @params;
		this.sym = new MqomSymmetric(@params);
		this.blc = new Mqomblc(sym);
		this.piop = new MqomPiop(sym);
		this.seedSize = @params.GetSeedSize();
		this.saltSize = @params.GetSaltSize();
		this.digestSize = @params.GetDigestSize();
		this.tau = @params.GetTau();
		this.nbEvalsLog = @params.GetNbEvalsLog();
		this.w = @params.GetW();
		this.mqN = @params.GetMqN();
		this.eta = @params.GetEta();
		this.extLog2 = @params.GetExtFieldLog2();
		this.extBytesPerElt = extLog2 / 8;
		this.pkSize = @params.GetPublicKeySize();
		this.skSize = @params.GetPrivateKeySize();
		this.sigSize = @params.GetSignatureSize();
		this.scratchMsgHash = new byte[digestSize];
		this.scratchCom1 = new byte[digestSize];
		this.scratchCom2 = new byte[digestSize];
		this.scratchHash = new byte[digestSize];
		this.scratchIStar = new int[tau];
		this.scratchTmp = new byte[tau * 2 + 2];
	}

	public static MqomEngine GetInstance(MqomParameters @params) {
		if (@params == null) {
			throw new System.ArgumentNullException(null, "params");
		}
		return new MqomEngine(@params);
	}

	public MqomParameters GetParameters() {
		return @params;
	}

	/* ============================ KeyGen ============================= */
	public void KeyGen(byte[] seedKey, byte[] sk, byte[] pk) {
		if (seedKey.Length != 2 * seedSize) {
			throw new System.ArgumentException("seedKey length wrong: expected " + (2 * seedSize) + " bytes, got " + seedKey.Length);
		}
		if (sk.Length != skSize) {
			throw new System.ArgumentException("sk length wrong: expected " + skSize + " bytes, got " + sk.Length);
		}
		if (pk.Length != pkSize) {
			throw new System.ArgumentException("pk length wrong: expected " + pkSize + " bytes, got " + pk.Length);
		}
		byte[] xBytes = new byte[@params.GetByteSizeFieldBase(mqN)];
		byte[] mseedEq = new byte[2 * seedSize];
		ShakeDigest xof = sym.NewXof();
		sym.XofUpdateTag(xof, 0);
		xof.BlockUpdate(seedKey, 0, 2 * seedSize);
		byte[] combined = new byte[xBytes.Length + 2 * seedSize];
		sym.XofSqueeze(xof, combined, 0, combined.Length);
		JavaSystem.Arraycopy(combined, 0, xBytes, 0, xBytes.Length);
		JavaSystem.Arraycopy(combined, xBytes.Length, mseedEq, 0, 2 * seedSize);
		// Compute y_i = x^T A_i x + b_i^T x (in K) for i = 0..m-1.
		int m = @params.GetMqM() / @params.GetMu();
		byte[] aHat = new byte[m * mqN * mqN * extBytesPerElt];
		byte[] bHat = new byte[m * mqN * extBytesPerElt];
		(new MqomExpand(sym)).Expand(mseedEq, aHat, bHat);
		int yBytes = m * extBytesPerElt;
		byte[] y = new byte[yBytes];
		byte[] vec = new byte[mqN * extBytesPerElt];
		for (int i = 0; i < m; i++) {
			int matOff = i * mqN * mqN * extBytesPerElt;
			int bOff = i * mqN * extBytesPerElt;
			int yi;
			if (extLog2 == 8) {
				MqomField.ExtBaseMatMultTriInf_gf256(@params.GetBaseFieldLog2(), aHat, matOff, xBytes, 0, vec, 0, mqN);
				yi = MqomField.BaseExtVectMult_baseToGf256(@params.GetBaseFieldLog2(), xBytes, 0, vec, 0, mqN);
				yi ^= MqomField.BaseExtVectMult_baseToGf256(@params.GetBaseFieldLog2(), xBytes, 0, bHat, bOff, mqN);
				y[i] = (byte)(yi & 0xFF);
			}
			else {
				MqomField.ExtBaseMatMultTriInf_gf256to2(@params.GetBaseFieldLog2(), aHat, matOff, xBytes, 0, vec, 0, mqN);
				yi = MqomField.BaseExtVectMult_baseToGf256to2(@params.GetBaseFieldLog2(), xBytes, 0, vec, 0, mqN);
				yi ^= MqomField.BaseExtVectMult_baseToGf256to2(@params.GetBaseFieldLog2(), xBytes, 0, bHat, bOff, mqN);
				MqomField.Gf256to2PutElt(y, 0, i, yi);
			}
		}
		// pk = mseed_eq || y
		JavaSystem.Arraycopy(mseedEq, 0, pk, 0, 2 * seedSize);
		JavaSystem.Arraycopy(y, 0, pk, 2 * seedSize, yBytes);
		// sk = pk || x
		JavaSystem.Arraycopy(pk, 0, sk, 0, pkSize);
		JavaSystem.Arraycopy(xBytes, 0, sk, pkSize, xBytes.Length);
	}

	/* ============================ Sign =============================== */
	public byte[] Sign(byte[] sk, byte[] msg, byte[] salt, byte[] mseed) {
		if (sk.Length != skSize) {
			throw new System.ArgumentException("sk length wrong: expected " + skSize + " bytes, got " + sk.Length);
		}
		if (salt.Length != saltSize) {
			throw new System.ArgumentException("salt length wrong: expected " + saltSize + " bytes, got " + salt.Length);
		}
		if (mseed.Length != seedSize) {
			throw new System.ArgumentException("mseed length wrong: expected " + seedSize + " bytes, got " + mseed.Length);
		}
		byte[] sig = new byte[sigSize];
		int pos = 0;
		JavaSystem.Arraycopy(salt, 0, sig, pos, saltSize);
		pos += saltSize;
		int com1Off = pos;
		pos += digestSize;
		int com2Off = pos;
		pos += digestSize;
		int serializedAlpha1Off = pos;
		int alpha1Block = @params.GetByteSizeFieldBase(eta * @params.GetMu());
		pos += tau * alpha1Block;
		int openingOff = pos;
		int nonceOff = sigSize - 4;
		// pk is sk[0..pkSize] — feed sk directly to xof4 below; no separate clone.
		// mseedEq is the public first 2*seedSize bytes of pk, but on the sign
		// side it is read from sk; xPacked IS the secret witness. Both are
		// allocated per call so witness-derived material does not linger.
		byte[] mseedEq = new byte[2 * seedSize];
		JavaSystem.Arraycopy(sk, 0, mseedEq, 0, 2 * seedSize);
		byte[] xPacked = new byte[@params.GetByteSizeFieldBase(mqN)];
		JavaSystem.Arraycopy(sk, pkSize, xPacked, 0, xPacked.Length);
		// msg_hash
		byte[] msgHash = scratchMsgHash;
		ShakeDigest xof = sym.NewXof();
		sym.XofUpdateTag(xof, 2);
		xof.BlockUpdate(msg, 0, msg.Length);
		sym.XofSqueeze(xof, msgHash, 0, digestSize);
		// BLC.Commit — the MPC-in-the-Head shares x0/u0/u1 carry secret
		// information correlated with the witness; allocated per call.
		Mqomblc.Key key = new Mqomblc.Key();
		int nExtBytes = mqN * extBytesPerElt;
		int etaExtBytes = eta * extBytesPerElt;
		byte[][] x0 = Arrays.New<byte>(tau, nExtBytes);
		byte[][] u0 = Arrays.New<byte>(tau, etaExtBytes);
		byte[][] u1 = Arrays.New<byte>(tau, etaExtBytes);
		byte[] com1 = scratchCom1;
		blc.Commit(mseed, salt, xPacked, com1, key, x0, u0, u1);
		JavaSystem.Arraycopy(com1, 0, sig, com1Off, digestSize);
		// ComputePAlpha — alpha shares carry witness information (alpha1 is
		// serialized into sig and is then public, alpha0 only feeds com2);
		// allocated per call.
		byte[][] alpha0 = Arrays.New<byte>(tau, etaExtBytes);
		byte[][] alpha1 = Arrays.New<byte>(tau, etaExtBytes);
		piop.ComputePAlpha(com1, mseedEq, xPacked, x0, u0, u1, alpha0, alpha1);
		// com2 = Hash3(alpha0 || alpha1) AND serialize alpha1 into sig.
		// For our supported (base, ext) pairs the in-memory layout of an
		// eta-vector matches the wire layout exactly (alpha1Block bytes =
		// byteSizeFieldExt(eta)), so we can absorb alpha0[e] / alpha1[e]
		// directly and copy alpha1[e] into sig in one move — no per-iteration
		// throwaway buffer needed.
		byte[] com2 = scratchCom2;
		ShakeDigest xof3 = sym.NewXof();
		sym.XofUpdateTag(xof3, 3);
		for (int e = 0; e < tau; e++) {
			xof3.BlockUpdate(alpha0[e], 0, alpha1Block);
		}
		for (int e = 0; e < tau; e++) {
			xof3.BlockUpdate(alpha1[e], 0, alpha1Block);
			JavaSystem.Arraycopy(alpha1[e], 0, sig, serializedAlpha1Off + e * alpha1Block, alpha1Block);
		}
		sym.XofSqueeze(xof3, com2, 0, digestSize);
		JavaSystem.Arraycopy(com2, 0, sig, com2Off, digestSize);
		// hash = Hash4(pk, com1, com2, msg_hash) — pk == sk[0..pkSize]
		byte[] hash = scratchHash;
		ShakeDigest xof4 = sym.NewXof();
		sym.XofUpdateTag(xof4, 4);
		xof4.BlockUpdate(sk, 0, pkSize);
		xof4.BlockUpdate(com1, 0, digestSize);
		xof4.BlockUpdate(com2, 0, digestSize);
		xof4.BlockUpdate(msgHash, 0, digestSize);
		sym.XofSqueeze(xof4, hash, 0, digestSize);
		// SampleChallenge — writes 4-byte nonce directly into sig at nonceOff.
		int[] iStar = scratchIStar;
		SampleChallenge(hash, iStar, sig, nonceOff);
		// BLC.Open
		blc.Open(key, iStar, sig, openingOff);
		return sig;
	}

	/* ============================ Verify ============================= */
	public bool Verify(byte[] pk, byte[] msg, byte[] sig) {
		if (pk.Length != pkSize || sig.Length != sigSize) {
			return false;
		}
		// pk = mseedEq (2*seedSize) || y; pass via offsets, no copies.
		int saltOff = 0;
		int com1Off = saltOff + saltSize;
		int com2Off = com1Off + digestSize;
		int serializedAlpha1Off = com2Off + digestSize;
		int alpha1Block = @params.GetByteSizeFieldBase(eta * @params.GetMu());
		int openingOff = serializedAlpha1Off + tau * alpha1Block;
		int nonceOff = sigSize - 4;
		byte[] msgHash = scratchMsgHash;
		ShakeDigest xof = sym.NewXof();
		sym.XofUpdateTag(xof, 2);
		xof.BlockUpdate(msg, 0, msg.Length);
		sym.XofSqueeze(xof, msgHash, 0, digestSize);
		byte[] hash = scratchHash;
		ShakeDigest xof4 = sym.NewXof();
		sym.XofUpdateTag(xof4, 4);
		xof4.BlockUpdate(pk, 0, pkSize);
		xof4.BlockUpdate(sig, com1Off, digestSize);
		xof4.BlockUpdate(sig, com2Off, digestSize);
		xof4.BlockUpdate(msgHash, 0, digestSize);
		sym.XofSqueeze(xof4, hash, 0, digestSize);
		int[] iStar = scratchIStar;
		int tmpLen = scratchTmp.Length;
		byte[] tmp = scratchTmp;
		ShakeDigest xof5 = sym.NewXof();
		sym.XofUpdateTag(xof5, 5);
		xof5.BlockUpdate(hash, 0, digestSize);
		xof5.BlockUpdate(sig, nonceOff, 4);
		sym.XofSqueeze(xof5, tmp, 0, tmpLen);
		for (int e = 0; e < tau; e++) {
			iStar[e] = ((tmp[2 * e] & 0xFF) + 256 * (tmp[2 * e + 1] & 0xFF)) & ((1 << nbEvalsLog) - 1);
		}
		int val = ((tmp[2 * tau] & 0xFF) + 256 * (tmp[2 * tau + 1] & 0xFF)) & ((1 << w) - 1);
		if (val != 0) {
			return false;
		}
		int nExtBytes = mqN * extBytesPerElt;
		int etaExtBytes = eta * extBytesPerElt;
		byte[][] xEval = Arrays.New<byte>(tau, nExtBytes);
		byte[][] uEval = Arrays.New<byte>(tau, etaExtBytes);
		// blc.eval still needs salt and com1 as byte[] (deeper signature change to take offsets).
		// The temporary slices here are small (saltSize + digestSize per verify)
		// and they only carry public information.
		byte[] salt = global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(sig, saltOff, saltOff + saltSize);
		byte[] com1 = global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(sig, com1Off, com1Off + digestSize);
		if (!blc.Eval(salt, com1, sig, openingOff, iStar, xEval, uEval)) {
			return false;
		}
		byte[][] alpha1 = Arrays.New<byte>(tau, etaExtBytes);
		for (int e = 0; e < tau; e++) {
			// wire layout == in-memory layout for our supported (base, ext) pairs
			JavaSystem.Arraycopy(sig, serializedAlpha1Off + e * alpha1Block, alpha1[e], 0, alpha1Block);
		}
		byte[][] alpha0 = Arrays.New<byte>(tau, etaExtBytes);
		// piop needs mseedEq and y as byte[]; mseedEq is pk[0..2*seedSize], y is pk[2*seedSize..].
		// Keep these as small slices for now — restructuring PIOP to take offsets is a deeper change.
		byte[] mseedEq = global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(pk, 0, 2 * seedSize);
		byte[] y = global::Org.BouncyCastle.Utilities.Arrays.CopyOfRange(pk, 2 * seedSize, pkSize);
		piop.RecomputePAlpha(com1, mseedEq, y, iStar, xEval, uEval, alpha1, alpha0);
		byte[] com2Recomputed = scratchCom2;
		ShakeDigest xof3 = sym.NewXof();
		sym.XofUpdateTag(xof3, 3);
		for (int e = 0; e < tau; e++) {
			xof3.BlockUpdate(alpha0[e], 0, alpha1Block);
		}
		for (int e = 0; e < tau; e++) {
			xof3.BlockUpdate(sig, serializedAlpha1Off + e * alpha1Block, alpha1Block);
		}
		sym.XofSqueeze(xof3, com2Recomputed, 0, digestSize);
		// Constant-time compare against sig[com2Off..] directly.
		int diff = 0;
		for (int i = 0; i < digestSize; i++) {
			diff |= ((sbyte)com2Recomputed[i] ^ (sbyte)sig[com2Off + i]) & 0xFF;
		}
		return diff == 0;
	}

	private void SampleChallenge(byte[] hash, int[] iStar, byte[] sig, int nonceOff) {
		long nonceInt = 0;
		int tmpLen = scratchTmp.Length;
		byte[] tmp = scratchTmp;
		for (; ; ) {
			sig[nonceOff] = (byte)(nonceInt & 0xFF);
			sig[nonceOff + 1] = (byte)((nonceInt >>> 8) & 0xFF);
			sig[nonceOff + 2] = (byte)((nonceInt >>> 16) & 0xFF);
			sig[nonceOff + 3] = (byte)((nonceInt >>> 24) & 0xFF);
			ShakeDigest xof = sym.NewXof();
			sym.XofUpdateTag(xof, 5);
			xof.BlockUpdate(hash, 0, digestSize);
			xof.BlockUpdate(sig, nonceOff, 4);
			sym.XofSqueeze(xof, tmp, 0, tmpLen);
			for (int e = 0; e < tau; e++) {
				iStar[e] = ((tmp[2 * e] & 0xFF) + 256 * (tmp[2 * e + 1] & 0xFF)) & ((1 << nbEvalsLog) - 1);
			}
			int val = ((tmp[2 * tau] & 0xFF) + 256 * (tmp[2 * tau + 1] & 0xFF)) & ((1 << w) - 1);
			if (val == 0) {
				return;
			}
			nonceInt++;
		}
	}
}
