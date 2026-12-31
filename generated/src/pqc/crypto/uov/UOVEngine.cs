namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using GF256Aes = Org.BouncyCastle.Math.Raw.GF256Aes;
using Gf16 = Org.BouncyCastle.Math.Raw.Gf16;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// Reference-style engine for the classic UOV signature scheme, ported from the
/// pqov reference C implementation (src/ref/blas_matrix_ref.c, src/ov.c,
/// src/ov_keypair.c, src/parallel_matrix_op.c).
/// </summary>
/// <remarks>
/// <para>
/// Variant: classic only — uncompressed public and secret keys.
/// The PKC and PKC-SKC compressed forms will be added in follow-up changes.
/// </para><para>
/// Public key layout (classic): P1 || P2 || P3, where P1 is a
/// batched upper-triangular V×V matrix, P2 is a V×O rectangular matrix and P3
/// is a batched upper-triangular O×O matrix. Each batched cell holds m=O
/// coefficients (one per equation) packed as either m bytes (GF256) or m/2
/// bytes (GF16).
/// </para><para>
/// Secret key layout (classic): sk_seed (32 bytes) || O
/// (V×O matrix, column-major) || P1 (same bytes as in pk) || S (= F2, the
/// linear-system matrix used during signing).</para>
/// </remarks>
internal sealed partial class UovEngine {
	private readonly UovParameters @params;

	private readonly bool gf16;

	private readonly int v;

	private readonly int m;

	private readonly int n;

	private readonly int vByte;

	private readonly int oByte;

	private readonly int nByte;

	private readonly int mByte;

	private readonly int pkP1Bytes;

	private readonly int pkP2Bytes;

	private readonly int pkP3Bytes;

	private readonly int oMapBytes;

	public UovEngine(UovParameters @params) {
		this.@params = @params;
		this.gf16 = @params.IsGF16;
		this.v = @params.V;
		this.m = @params.M;
		this.n = @params.N;
		this.vByte = @params.VByte;
		this.oByte = @params.OByte;
		this.nByte = @params.NByte;
		this.mByte = @params.MByte;
		this.pkP1Bytes = @params.PkP1Bytes;
		this.pkP2Bytes = @params.PkP2Bytes;
		this.pkP3Bytes = @params.PkP3Bytes;
		this.oMapBytes = @params.OMapBytes;
	}

	public UovParameters GetParameters() {
		return @params;
	}

	public byte[][] GenerateKeyPair(SecureRandom random) {
		byte[] skSeed = new byte[UovParameters.SkSeedBytes];
		random.NextBytes(skSeed);
		return GenerateKeyPair(skSeed);
	}

	/// <summary>
	/// UOV key generation from a fixed 32-byte seed. The returned pk/sk
	/// encoding follows the parameter set's variant — classic emits the full
	/// pk/sk; PKC emits (pk_seed||P3) and full sk; PKC-SKC emits (pk_seed||P3)
	/// and seed-only sk. Returns {pk, sk}.
	/// </summary>
	public byte[][] GenerateKeyPair(byte[] skSeed) {
		if (skSeed == null || skSeed.Length != UovParameters.SkSeedBytes) {
			throw new System.ArgumentException("sk_seed must be " + UovParameters.SkSeedBytes + " bytes");
		}
		// Always run the classic key-expansion path internally to obtain P1, P2,
		// P3 and F2 — variant only affects which subset is serialised.
		byte[] expanded = Shake256(skSeed, UovParameters.PkSeedBytes + oMapBytes);
		byte[] classicSk = null;
		try {
			// pkSeed lives at expanded[0..PK_SEED_BYTES); oMap (secret) lives at
			// expanded[PK_SEED_BYTES..]. Read pkSeed in place from `expanded`
			// (16 bytes, public) and oMap in place too — avoids duplicating
			// the multi-MB secret buffer.
			int oMapInExp = UovParameters.PkSeedBytes;
			byte[] p1p2 = AesCtrPrng(expanded, 0, pkP1Bytes + pkP2Bytes);
			// Build full classic pk so we can compute P3 in place (all public).
			byte[] classicPk = new byte[pkP1Bytes + pkP2Bytes + pkP3Bytes];
			JavaSystem.Arraycopy(p1p2, 0, classicPk, 0, pkP1Bytes + pkP2Bytes);
			// Build full classic sk so we can compute F2 in place (SECRET).
			int classicSkBytes = UovParameters.SkSeedBytes + oMapBytes + pkP1Bytes + pkP2Bytes;
			classicSk = new byte[classicSkBytes];
			JavaSystem.Arraycopy(skSeed, 0, classicSk, 0, UovParameters.SkSeedBytes);
			JavaSystem.Arraycopy(expanded, oMapInExp, classicSk, UovParameters.SkSeedBytes, oMapBytes);
			JavaSystem.Arraycopy(p1p2, 0, classicSk, UovParameters.SkSeedBytes + oMapBytes, pkP1Bytes);
			int skSOff = UovParameters.SkSeedBytes + oMapBytes + pkP1Bytes;
			int pkP3Off = pkP1Bytes + pkP2Bytes;
			CalculateF2P3(classicSk, skSOff, classicPk, pkP3Off, classicPk, 0, p1p2, pkP1Bytes, expanded, oMapInExp);
			byte[] pk;
			if (@params.IsCompressedPublicKey) {
				pk = new byte[UovParameters.PkSeedBytes + pkP3Bytes];
				JavaSystem.Arraycopy(expanded, 0, pk, 0, UovParameters.PkSeedBytes);
				JavaSystem.Arraycopy(classicPk, pkP3Off, pk, UovParameters.PkSeedBytes, pkP3Bytes);
			}
			else {
				pk = classicPk;
			}
			byte[] sk;
			if (@params.IsCompressedSecretKey) {
				sk = Arrays.Clone(skSeed);
				// classicSk is discarded — let the finally scrub it.
			}
			else {
				sk = classicSk;
				classicSk = null;
				// ownership transferred to caller; do not scrub.
			}
			return new byte[][] { pk, sk };
		}
		finally {
			// expanded contains pk_seed (public) + O (secret); scrub the whole
			// thing for simplicity. classicSk only needs scrubbing in the
			// PKC-SKC path (where it isn't returned).
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(expanded, unchecked((byte)(0)));
			if (classicSk != null) {
				global::Org.BouncyCastle.Sharpen.Arrays.Fill(classicSk, unchecked((byte)(0)));
			}
		}
	}

	/// <summary>
	/// Re-derive the classic public-key encoding (P1 || P2 || P3) from a
	/// compressed (pk_seed || P3) input.
	/// </summary>
	public byte[] ExpandPublicKey(byte[] compressedPk) {
		if (compressedPk == null || compressedPk.Length != UovParameters.PkSeedBytes + pkP3Bytes) {
			throw new System.ArgumentException("compressed pk wrong length for " + @params.Name);
		}
		// Read pk_seed in place from compressedPk (16 bytes, public).
		byte[] p1p2 = AesCtrPrng(compressedPk, 0, pkP1Bytes + pkP2Bytes);
		byte[] classicPk = new byte[pkP1Bytes + pkP2Bytes + pkP3Bytes];
		JavaSystem.Arraycopy(p1p2, 0, classicPk, 0, pkP1Bytes + pkP2Bytes);
		JavaSystem.Arraycopy(compressedPk, UovParameters.PkSeedBytes, classicPk, pkP1Bytes + pkP2Bytes, pkP3Bytes);
		return classicPk;
	}

	/// <summary>Re-derive the full classic secret-key encoding from a 32-byte seed.</summary>
	public byte[] ExpandSecretKey(byte[] skSeed) {
		if (skSeed == null || skSeed.Length != UovParameters.SkSeedBytes) {
			throw new System.ArgumentException("sk_seed must be " + UovParameters.SkSeedBytes + " bytes");
		}
		byte[] expanded = Shake256(skSeed, UovParameters.PkSeedBytes + oMapBytes);
		// pk_seed lives at expanded[0..PK_SEED_BYTES) (public); oMap lives at
		// expanded[PK_SEED_BYTES..] (secret). Read pk_seed in place — no
		// copyOfRange needed.
		int oMapInExp = UovParameters.PkSeedBytes;
		byte[] p1p2 = AesCtrPrng(expanded, 0, pkP1Bytes + pkP2Bytes);
		int classicSkBytes = UovParameters.SkSeedBytes + oMapBytes + pkP1Bytes + pkP2Bytes;
		byte[] classicSk = new byte[classicSkBytes];
		JavaSystem.Arraycopy(skSeed, 0, classicSk, 0, UovParameters.SkSeedBytes);
		JavaSystem.Arraycopy(expanded, oMapInExp, classicSk, UovParameters.SkSeedBytes, oMapBytes);
		JavaSystem.Arraycopy(p1p2, 0, classicSk, UovParameters.SkSeedBytes + oMapBytes, pkP1Bytes);
		// calculate_F2 in reference: S = P2; S += (P1 + P1^T) * O.
		// (P1 + P1^T) has zero diagonal in char 2, so executing trimat and
		// trimat-transpose sequentially cancels the diagonal duplication
		// automatically (this is what batch_2trimat_madd_gf{16,256} encodes
		// explicitly via the diagonal-memset in the reference C).
		int sOff = UovParameters.SkSeedBytes + oMapBytes + pkP1Bytes;
		JavaSystem.Arraycopy(p1p2, pkP1Bytes, classicSk, sOff, pkP2Bytes);
		BatchTrimatMadd(classicSk, sOff, p1p2, 0, expanded, oMapInExp, v, vByte, m, oByte);
		BatchTrimatTrMadd(classicSk, sOff, p1p2, 0, expanded, oMapInExp, v, vByte, m, oByte);
		// expanded holds O (secret) — scrub before drop; pkSeed and p1p2 are
		// public so don't need scrubbing here.
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(expanded, unchecked((byte)(0)));
		return classicSk;
	}

	/// <summary>
	/// UOV sign: produces a signature of <c>params.getSignatureBytes()</c>
	/// bytes (n bytes packed || 16-byte salt). If the parameter set is the
	/// PKC-SKC variant (sk = sk_seed only), the full secret key is first
	/// expanded internally.
	/// </summary>
	public byte[] Sign(byte[] sk, byte[] message, SecureRandom random) {
		if (sk == null) {
			throw new System.ArgumentException("sk cannot be null");
		}
		byte[] owned = null;
		try {
			if (@params.IsCompressedSecretKey) {
				// expandSecretKey validates sk.length == SK_SEED_BYTES.
				owned = ExpandSecretKey(sk);
				sk = owned;
			}
			else if (sk.Length != @params.ClassicSecretKeyBytes) {
				throw new System.ArgumentException("sk wrong length for " + @params.Name);
			}
			return SignInternal(sk, message, random);
		}
		finally {
			// If we expanded the seed, the expanded buffer is locally owned
			// and secret — scrub it. The caller's array stays untouched.
			if (owned != null) {
				global::Org.BouncyCastle.Sharpen.Arrays.Fill(owned, unchecked((byte)(0)));
			}
		}
	}

	/// <summary>
	/// Variant of <see cref="UovEngine.Sign"/> that reads the
	/// caller-supplied secret-key parameters' internal bytes directly without
	/// cloning. Saves multi-MB allocations per sign for the classic / PKC
	/// variants (where the full sk is held in the params object).
	/// </summary>
	public byte[] Sign(UovPrivateKeyParameters privKey, byte[] message, SecureRandom random) {
		if (privKey == null) {
			throw new System.ArgumentException("privKey cannot be null");
		}
		if (privKey.GetParameters() != @params && !privKey.GetParameters().Name.Equals(@params.Name)) {
			throw new System.ArgumentException("private key parameter set " + privKey.GetParameters().Name + " does not match engine " + @params.Name);
		}
		byte[] sk = privKey.BorrowEncoded();
		byte[] owned = null;
		try {
			if (@params.IsCompressedSecretKey) {
				// expandSecretKey allocates a fresh full sk from the borrowed
				// seed; no clone of the caller's array is needed.
				owned = ExpandSecretKey(sk);
				sk = owned;
			}
			// Length was already validated in the params constructor.
			return SignInternal(sk, message, random);
		}
		finally {
			if (owned != null) {
				global::Org.BouncyCastle.Sharpen.Arrays.Fill(owned, unchecked((byte)(0)));
			}
		}
	}

	private byte[] SignInternal(byte[] sk, byte[] message, SecureRandom random) {
		int skSeedOff = 0;
		int oMapOff = UovParameters.SkSeedBytes;
		int p1Off = oMapOff + oMapBytes;
		int sOff = p1Off + pkP1Bytes;
		byte[] salt = new byte[UovParameters.SaltBytes];
		random.NextBytes(salt);
		ShakeDigest msgSalt = new ShakeDigest(256);
		msgSalt.BlockUpdate(message, 0, message.Length);
		msgSalt.BlockUpdate(salt, 0, UovParameters.SaltBytes);
		ShakeDigest withSecret = new ShakeDigest(msgSalt);
		withSecret.BlockUpdate(sk, skSeedOff, UovParameters.SkSeedBytes);
		byte[] y = new byte[mByte];
		msgSalt.OutputFinal(y, 0, mByte);
		// Secret intermediate buffers. y, salt, w, sig stay public (they end
		// up in or are derived from the signature itself).
		byte[] vinegar = new byte[vByte];
		byte[] xOil = new byte[oByte];
		byte[] matL1 = new byte[m * oByte];
		byte[] rhs = new byte[oByte];
		byte[] oTimesX = null;
		try {
			bool solved = false;
			for (int attempt = 0; attempt < 256; attempt++) {
				ShakeDigest h = new ShakeDigest(withSecret);
				h.Update((byte)(attempt & 0xff));
				h.OutputFinal(vinegar, 0, vByte);
				GfmatProd(matL1, sk, sOff, m * oByte, v, vinegar);
				BatchQuadTrimatEval(rhs, sk, p1Off, vinegar, v, mByte);
				for (int i = 0; i < mByte; i++) {
					rhs[i] ^= y[i];
				}
				int rank = GaussianElim(matL1, rhs, m);
				if (rank == 0) {
					continue;
				}
				BackSubstitute(rhs, matL1, m);
				JavaSystem.Arraycopy(rhs, 0, xOil, 0, oByte);
				solved = true;
				break;
			}
			if (!solved) {
				throw new System.InvalidOperationException("UOV signing exhausted vinegar attempts");
			}
			// Write the signature directly — sig[0..vByte] = vinegar XOR
			// O*x_oil, sig[vByte..nByte] = x_oil, sig[nByte..] = salt. The
			// intermediate `w` buffer from the previous version was just an
			// alias for sig[0..nByte] before the salt was appended; folding
			// it into sig avoids one nByte allocation + copy per sign.
			byte[] sig = new byte[@params.SignatureBytes];
			JavaSystem.Arraycopy(vinegar, 0, sig, 0, vByte);
			JavaSystem.Arraycopy(xOil, 0, sig, vByte, oByte);
			oTimesX = new byte[vByte];
			GfmatProd(oTimesX, sk, oMapOff, vByte, m, xOil);
			for (int i = 0; i < vByte; i++) {
				sig[i] ^= oTimesX[i];
			}
			JavaSystem.Arraycopy(salt, 0, sig, nByte, UovParameters.SaltBytes);
			return sig;
		}
		finally {
			// Scrub all secret-correlated intermediates. The SHAKE state
			// `withSecret` (seeded with sk_seed) doesn't expose a zeroise
			// hook in BC's SHAKEDigest; rely on the local going out of scope
			// and GC clearing memory in due course.
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(vinegar, unchecked((byte)(0)));
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(xOil, unchecked((byte)(0)));
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(matL1, unchecked((byte)(0)));
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(rhs, unchecked((byte)(0)));
			if (oTimesX != null) {
				global::Org.BouncyCastle.Sharpen.Arrays.Fill(oTimesX, unchecked((byte)(0)));
			}
		}
	}

	/// <summary>
	/// UOV verify. Accepts either the classic public key or the compressed
	/// (pk_seed || P3) form, depending on the parameter set's variant — the
	/// compressed form is expanded to classic before evaluation.
	/// </summary>
	public bool Verify(byte[] pk, byte[] message, byte[] sig) {
		if (sig == null || sig.Length != @params.SignatureBytes) {
			return false;
		}
		if (pk == null) {
			throw new System.ArgumentException("pk cannot be null");
		}
		if (@params.IsCompressedPublicKey) {
			// expandPublicKey validates pk.length == PK_SEED_BYTES + pkP3Bytes.
			pk = ExpandPublicKey(pk);
		}
		else if (pk.Length != @params.ClassicPublicKeyBytes) {
			throw new System.ArgumentException("pk wrong length for " + @params.Name);
		}
		return VerifyInternal(pk, message, sig);
	}

	/// <summary>
	/// Variant of <see cref="UovEngine.Verify"/> that reads the
	/// caller-supplied public-key parameters' internal bytes directly without
	/// cloning. Saves multi-MB allocations per verify for the classic
	/// variant.
	/// </summary>
	public bool Verify(UovPublicKeyParameters pubKey, byte[] message, byte[] sig) {
		if (sig == null || sig.Length != @params.SignatureBytes) {
			return false;
		}
		if (pubKey == null) {
			throw new System.ArgumentException("pubKey cannot be null");
		}
		if (pubKey.GetParameters() != @params && !pubKey.GetParameters().Name.Equals(@params.Name)) {
			throw new System.ArgumentException("public key parameter set " + pubKey.GetParameters().Name + " does not match engine " + @params.Name);
		}
		byte[] pk = pubKey.BorrowEncoded();
		if (@params.IsCompressedPublicKey) {
			// expandPublicKey allocates a fresh full pk; no clone needed.
			pk = ExpandPublicKey(pk);
		}
		return VerifyInternal(pk, message, sig);
	}

	private bool VerifyInternal(byte[] pk, byte[] message, byte[] sig) {
		byte[] expected = new byte[mByte];
		ShakeDigest h = new ShakeDigest(256);
		h.BlockUpdate(message, 0, message.Length);
		h.BlockUpdate(sig, nByte, UovParameters.SaltBytes);
		h.OutputFinal(expected, 0, mByte);
		byte[] computed = new byte[mByte];
		PublicMap(computed, pk, sig);
		return Arrays.ConstantTimeAreEqual(expected, computed);
	}

	// -------------- batched matrix ops (reference path) --------------------
	internal void CalculateF2P3(byte[] s, int sOff, byte[] p3, int p3Off, byte[] p1Src, int p1Off, byte[] p2Src, int p2Off, byte[] oMap, int oMapOff) {
		if (s != p2Src || sOff != p2Off) {
			JavaSystem.Arraycopy(p2Src, p2Off, s, sOff, pkP2Bytes);
		}
		BatchTrimatMadd(s, sOff, p1Src, p1Off, oMap, oMapOff, v, vByte, m, oByte);
		BatchUpperMatTrXMat(p3, p3Off, oMap, oMapOff, v, vByte, m, s, sOff, m, oByte);
		BatchTrimatTrMadd(s, sOff, p1Src, p1Off, oMap, oMapOff, v, vByte, m, oByte);
	}

	private void BatchTrimatMadd(byte[] bC, int cOff, byte[] btriA, int aOff, byte[] b, int bOff, int bHeight, int sizeBcolvec, int bWidth, int sizeBatch) {
		if (gf16) {
			BatchTrimatMaddGF16(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch);
		}
		else {
			BatchTrimatMaddGF256(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch);
		}
	}

	private void BatchTrimatTrMadd(byte[] bC, int cOff, byte[] btriA, int aOff, byte[] b, int bOff, int bHeight, int sizeBcolvec, int bWidth, int sizeBatch) {
		if (gf16) {
			BatchTrimatTrMaddGF16(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch);
		}
		else {
			BatchTrimatTrMaddGF256(bC, cOff, btriA, aOff, b, bOff, bHeight, sizeBcolvec, bWidth, sizeBatch);
		}
	}

	private void BatchUpperMatTrXMat(byte[] bC, int cOff, byte[] aToTr, int aOff, int aHeight, int sizeAcolvec, int aWidth, byte[] bB, int bOff, int bWidth, int sizeBatch) {
		if (gf16) {
			BatchUpperMatTrXMatGF16(bC, cOff, aToTr, aOff, aHeight, sizeAcolvec, aWidth, bB, bOff, bWidth, sizeBatch);
		}
		else {
			BatchUpperMatTrXMatGF256(bC, cOff, aToTr, aOff, aHeight, sizeAcolvec, aWidth, bB, bOff, bWidth, sizeBatch);
		}
	}

	private void BatchTrimatMaddGF256(byte[] bC, int cOff, byte[] btriA, int aOff, byte[] b, int bOff, int bHeight, int sizeBcolvec, int bWidth, int sizeBatch) {
		byte[] tmp = new byte[sizeBatch];
		int aHeight = bHeight;
		for (int i = 0; i < aHeight; i++) {
			for (int j = 0; j < bWidth; j++) {
				Gf256MatProd(tmp, 0, btriA, aOff, sizeBatch, aHeight - i, b, bOff + j * sizeBcolvec + i);
				GF.VecAdd(bC, cOff, tmp, 0, sizeBatch);
				cOff += sizeBatch;
			}
			aOff += sizeBatch * (aHeight - i);
		}
	}

	private void BatchTrimatMaddGF16(byte[] bC, int cOff, byte[] btriA, int aOff, byte[] b, int bOff, int bHeight, int sizeBcolvec, int bWidth, int sizeBatch) {
		int aHeight = bHeight;
		byte[] b2 = new byte[bWidth * sizeBcolvec];
		for (int i = 0; i < bWidth; i++) {
			int @base = bOff + i * sizeBcolvec;
			for (int j = 0; j < sizeBcolvec - 1; j++) {
				b2[i * sizeBcolvec + j] = (byte)(((b[@base + j] & 0xff) >>> 4) | ((b[@base + j + 1] & 0xff) << 4));
			}
			b2[i * sizeBcolvec + sizeBcolvec - 1] = (byte)((b[@base + sizeBcolvec - 1] & 0xff) >>> 4);
		}
		byte[] tmp = new byte[sizeBatch];
		for (int i = 0; i < aHeight; i += 2) {
			for (int j = 0; j < bWidth; j++) {
				Gf16MatProd(tmp, 0, btriA, aOff, sizeBatch, aHeight - i, b, bOff + j * sizeBcolvec + (i / 2));
				GF.VecAdd(bC, cOff, tmp, 0, sizeBatch);
				cOff += sizeBatch;
			}
			aOff += sizeBatch * (aHeight - i);
			for (int j = 0; j < bWidth; j++) {
				Gf16MatProd(tmp, 0, btriA, aOff, sizeBatch, aHeight - i - 1, b2, j * sizeBcolvec + (i / 2));
				GF.VecAdd(bC, cOff, tmp, 0, sizeBatch);
				cOff += sizeBatch;
			}
			aOff += sizeBatch * (aHeight - i - 1);
		}
	}

	private void BatchTrimatTrMaddGF256(byte[] bC, int cOff, byte[] btriA, int aOff, byte[] b, int bOff, int bHeight, int sizeBcolvec, int bWidth, int sizeBatch) {
		int aHeight = bHeight;
		byte[] row = new byte[aHeight * sizeBatch];
		for (int i = 0; i < aHeight; i++) {
			int ptr = aOff + i * sizeBatch;
			for (int j = 0; j < i; j++) {
				JavaSystem.Arraycopy(btriA, ptr, row, j * sizeBatch, sizeBatch);
				ptr += (aHeight - j - 1) * sizeBatch;
			}
			JavaSystem.Arraycopy(btriA, ptr, row, i * sizeBatch, sizeBatch);
			byte[] tmp = new byte[sizeBatch];
			for (int j = 0; j < bWidth; j++) {
				Gf256MatProd(tmp, 0, row, 0, sizeBatch, i + 1, b, bOff + j * sizeBcolvec);
				GF.VecAdd(bC, cOff, tmp, 0, sizeBatch);
				cOff += sizeBatch;
			}
		}
	}

	private void BatchTrimatTrMaddGF16(byte[] bC, int cOff, byte[] btriA, int aOff, byte[] b, int bOff, int bHeight, int sizeBcolvec, int bWidth, int sizeBatch) {
		int aHeight = bHeight;
		byte[] row = new byte[aHeight * sizeBatch];
		byte[] tmp = new byte[sizeBatch];
		for (int i = 0; i < aHeight; i++) {
			int ptr = aOff + i * sizeBatch;
			for (int j = 0; j < i; j++) {
				JavaSystem.Arraycopy(btriA, ptr, row, j * sizeBatch, sizeBatch);
				ptr += (aHeight - j - 1) * sizeBatch;
			}
			JavaSystem.Arraycopy(btriA, ptr, row, i * sizeBatch, sizeBatch);
			for (int j = 0; j < bWidth; j++) {
				Gf16MatProd(tmp, 0, row, 0, sizeBatch, i + 1, b, bOff + j * sizeBcolvec);
				GF.VecAdd(bC, cOff, tmp, 0, sizeBatch);
				cOff += sizeBatch;
			}
		}
	}

	private void BatchUpperMatTrXMatGF256(byte[] bC, int cOff, byte[] aToTr, int aOff, int aHeight, int sizeAcolvec, int aWidth, byte[] bB, int bOff, int bWidth, int sizeBatch) {
		int atrHeight = aWidth;
		int atrWidth = aHeight;
		byte[] row = new byte[bWidth * sizeBatch];
		for (int i = 0; i < atrHeight; i++) {
			Gf256MatProd(row, 0, bB, bOff, bWidth * sizeBatch, atrWidth, aToTr, aOff + sizeAcolvec * i);
			int ptr = cOff + i * sizeBatch;
			for (int j = 0; j < i; j++) {
				GF.VecAdd(bC, ptr, row, j * sizeBatch, sizeBatch);
				ptr += (bWidth - j - 1) * sizeBatch;
			}
			JavaSystem.Arraycopy(row, i * sizeBatch, bC, ptr, sizeBatch * (bWidth - i));
		}
	}

	private void BatchUpperMatTrXMatGF16(byte[] bC, int cOff, byte[] aToTr, int aOff, int aHeight, int sizeAcolvec, int aWidth, byte[] bB, int bOff, int bWidth, int sizeBatch) {
		int atrHeight = aWidth;
		int atrWidth = aHeight;
		byte[] row = new byte[bWidth * sizeBatch];
		for (int i = 0; i < atrHeight; i++) {
			Gf16MatProd(row, 0, bB, bOff, bWidth * sizeBatch, atrWidth, aToTr, aOff + sizeAcolvec * i);
			int ptr = cOff + i * sizeBatch;
			for (int j = 0; j < i; j++) {
				GF.VecAdd(bC, ptr, row, j * sizeBatch, sizeBatch);
				ptr += (bWidth - j - 1) * sizeBatch;
			}
			JavaSystem.Arraycopy(row, i * sizeBatch, bC, ptr, sizeBatch * (bWidth - i));
		}
	}

	// -------------- gfmat_prod (reference) --------------------------------
	private void GfmatProd(byte[] c, byte[] matA, int aOff, int vecBytes, int width, byte[] b) {
		if (gf16) {
			Gf16MatProd(c, 0, matA, aOff, vecBytes, width, b, 0);
		}
		else {
			Gf256MatProd(c, 0, matA, aOff, vecBytes, width, b, 0);
		}
	}

	private static void Gf256MatProd(byte[] c, int cOff, byte[] matA, int aOff, int vecBytes, int width, byte[] b, int bOff) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(c, cOff, cOff + vecBytes, unchecked((byte)(0)));
		for (int i = 0; i < width; i++) {
			GF.VecMadd256(c, cOff, matA, aOff, b[bOff + i] & 0xff, vecBytes);
			aOff += vecBytes;
		}
	}

	private static void Gf16MatProd(byte[] c, int cOff, byte[] matA, int aOff, int vecBytes, int width, byte[] b, int bOff) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(c, cOff, cOff + vecBytes, unchecked((byte)(0)));
		for (int i = 0; i < width; i++) {
			int bb = GF.GetEle16(b, bOff * 2 + i);
			// ^ when b is packed and bOff is a byte offset, accessing the i-th nibble.
			GF.VecMadd16(c, cOff, matA, aOff, bb, vecBytes);
			aOff += vecBytes;
		}
	}

	// -------------- batch_quad_trimat_eval (reference) --------------------
	private void BatchQuadTrimatEval(byte[] y, byte[] trimat, int aOff, byte[] x, int dim, int sizeBatch) {
		if (gf16) {
			BatchQuadTrimatEvalGF16(y, trimat, aOff, x, dim, sizeBatch);
		}
		else {
			BatchQuadTrimatEvalGF256(y, trimat, aOff, x, dim, sizeBatch);
		}
	}

	private static void BatchQuadTrimatEvalGF256(byte[] y, byte[] trimat, int aOff, byte[] x, int dim, int sizeBatch) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(y, 0, sizeBatch, unchecked((byte)(0)));
		byte[] tmp = new byte[sizeBatch];
		for (int i = 0; i < dim; i++) {
			Gf256MatProd(tmp, 0, trimat, aOff, sizeBatch, dim - i, x, i);
			GF.VecMadd256(y, 0, tmp, 0, x[i] & 0xff, sizeBatch);
			aOff += (dim - i) * sizeBatch;
		}
	}

	private static void BatchQuadTrimatEvalGF16(byte[] y, byte[] trimat, int aOff, byte[] x, int dim, int sizeBatch) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(y, 0, sizeBatch, unchecked((byte)(0)));
		byte[] tmp = new byte[sizeBatch];
		int xByteLen = (dim + 1) >>> 1;
		byte[] x2 = new byte[xByteLen];
		for (int j = 0; j < xByteLen - 1; j++) {
			x2[j] = (byte)(((x[j] & 0xff) >>> 4) | ((x[j + 1] & 0xff) << 4));
		}
		x2[xByteLen - 1] = (byte)((x[xByteLen - 1] & 0xff) >>> 4);
		for (int i = 0; i < dim; i += 2) {
			Gf16MatProd(tmp, 0, trimat, aOff, sizeBatch, dim - i, x, i / 2);
			GF.VecMadd16(y, 0, tmp, 0, GF.GetEle16(x, i), sizeBatch);
			aOff += (dim - i) * sizeBatch;
			Gf16MatProd(tmp, 0, trimat, aOff, sizeBatch, dim - i - 1, x2, i / 2);
			GF.VecMadd16(y, 0, tmp, 0, GF.GetEle16(x, i + 1), sizeBatch);
			aOff += (dim - i - 1) * sizeBatch;
		}
	}

	// -------------- ov_publicmap (reference simplified) -------------------
	internal void PublicMap(byte[] y, byte[] pk, byte[] w) {
		// y[k] = sum_{0<=i<=j<N} Q[i][j][k] * w[i] * w[j] where the upper-
		// triangular pk is stored as three contiguous blocks P1 || P2 || P3:
		//   P1: 0 <= i <= j < V                      (V*(V+1)/2 cells)
		//   P2: 0 <= i < V, V <= j < N               (V*O cells)
		//   P3: V <= i <= j < N                      (O*(O+1)/2 cells)
		// Each cell is sizeBatch=mByte bytes. The standard
		// batch_quad_trimat_eval(y, pk, w, n, mByte) form would assume
		// P1/P2 interleaved row-by-row — the pqov pk layout does NOT, so we
		// walk the three regions explicitly.
		if (gf16) {
			PublicMapGF16(y, pk, w);
		}
		else {
			PublicMapGF256(y, pk, w);
		}
	}

	private void PublicMapGF256(byte[] y, byte[] pk, byte[] w) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(y, 0, mByte, unchecked((byte)(0)));
		byte[] tmp = new byte[mByte];
		int p1Off = 0;
		int p2Off = pkP1Bytes;
		int p3Off = pkP1Bytes + pkP2Bytes;
		// P1 + P2 rows
		for (int i = 0; i < v; i++) {
			// tmp = sum_{j=i..V-1} P1[i][j-i] * w[j]
			Gf256MatProd(tmp, 0, pk, p1Off, mByte, v - i, w, i);
			// tmp += sum_{j=0..O-1} P2[i][j] * w[V+j]
			for (int j = 0; j < m; j++) {
				GF.VecMadd256(tmp, 0, pk, p2Off + j * mByte, w[v + j] & 0xff, mByte);
			}
			GF.VecMadd256(y, 0, tmp, 0, w[i] & 0xff, mByte);
			p1Off += (v - i) * mByte;
			p2Off += m * mByte;
		}
		// P3 rows
		for (int i = 0; i < m; i++) {
			Gf256MatProd(tmp, 0, pk, p3Off, mByte, m - i, w, v + i);
			GF.VecMadd256(y, 0, tmp, 0, w[v + i] & 0xff, mByte);
			p3Off += (m - i) * mByte;
		}
	}

	private void PublicMapGF16(byte[] y, byte[] pk, byte[] w) {
		global::Org.BouncyCastle.Sharpen.Arrays.Fill(y, 0, mByte, unchecked((byte)(0)));
		byte[] tmp = new byte[mByte];
		int p1Off = 0;
		int p2Off = pkP1Bytes;
		int p3Off = pkP1Bytes + pkP2Bytes;
		// We need a packed "w[i:]" pointer; use the dual-byte preshift trick
		// for odd column offsets, matching the gf16 trimat eval path.
		byte[] wShift = new byte[nByte];
		for (int j = 0; j < nByte - 1; j++) {
			wShift[j] = (byte)(((w[j] & 0xff) >>> 4) | ((w[j + 1] & 0xff) << 4));
		}
		wShift[nByte - 1] = (byte)((w[nByte - 1] & 0xff) >>> 4);
		// P1: rows i in [0, V), columns j in [i, V)
		for (int i = 0; i < v; i++) {
			byte[] src = (i % 2 == 0) ? w : wShift;
			int srcOff = i / 2;
			Gf16MatProd(tmp, 0, pk, p1Off, mByte, v - i, src, srcOff);
			// P2 contribution: P2[i] is a row of m cells, multiplied by w[V..V+m-1]
			for (int j = 0; j < m; j++) {
				GF.VecMadd16(tmp, 0, pk, p2Off + j * mByte, GF.GetEle16(w, v + j), mByte);
			}
			GF.VecMadd16(y, 0, tmp, 0, GF.GetEle16(w, i), mByte);
			p1Off += (v - i) * mByte;
			p2Off += m * mByte;
		}
		// P3: rows i' in [0, O), columns j' in [i', O), accessed via w[V+i'..V+O-1]
		for (int i = 0; i < m; i++) {
			int colIdx = v + i;
			byte[] src = (colIdx % 2 == 0) ? w : wShift;
			int srcOff = colIdx / 2;
			Gf16MatProd(tmp, 0, pk, p3Off, mByte, m - i, src, srcOff);
			GF.VecMadd16(y, 0, tmp, 0, GF.GetEle16(w, colIdx), mByte);
			p3Off += (m - i) * mByte;
		}
	}

	// -------------- gaussian elimination + back substitute ---------------
	//
	// Input layout (matches reference C):
	//   sqmat_a (len*len bytes for GF256, len*len/2 bytes for GF16) stored
	//   column-major: column j is the j-th oil-variable's coefficients
	//   across the m=len equations.
	//   constant (mByte bytes packed) is the RHS.
	//
	// After gaussianElim returns rank=1, sqmat_a is rewritten in ROW-MAJOR
	// upper-triangular row-echelon form, with constant updated. Then
	// backSubstitute resolves constant in-place to the oil solution.
	internal int GaussianElim(byte[] sqmatA, byte[] constant, int len) {
		if (gf16) {
			return GaussianElimGF16(sqmatA, constant, len);
		}
		return GaussianElimGF256(sqmatA, constant, len);
	}

	internal void BackSubstitute(byte[] constant, byte[] sqRowMatA, int len) {
		if (gf16) {
			BackSubstituteGF16(constant, sqRowMatA, len);
		}
		else {
			BackSubstituteGF256(constant, sqRowMatA, len);
		}
	}

	private static int GaussianElimGF256(byte[] sqmatA, byte[] constant, int len) {
		int height = len;
		int width = len + 1;
		// augmented column
		byte[] mat = new byte[height * width];
		try {
			for (int i = 0; i < height; i++) {
				int aiOff = i * width;
				for (int j = 0; j < height; j++) {
					mat[aiOff + j] = sqmatA[j * len + i];
				}
				mat[aiOff + height] = constant[i];
			}
			int r8 = 1;
			for (int i = 0; i < height; i++) {
				int aiOff = i * width;
				int iStart = i;
				for (int j = i + 1; j < height; j++) {
					int ajOff = j * width;
					int condition = 1 - GF.IsNonzero256(mat[aiOff + i] & 0xff);
					GF.VecConditionalAdd(mat, aiOff + iStart, condition, mat, ajOff + iStart, width - iStart);
				}
				int pivot = mat[aiOff + i] & 0xff;
				r8 &= GF.IsNonzero256(pivot);
				int inv = GF256Aes.Inv(pivot);
				GF.VecMulScalar256(mat, aiOff + iStart, inv, width - iStart);
				for (int j = i + 1; j < height; j++) {
					int ajOff = j * width;
					GF.VecMadd256(mat, ajOff + iStart, mat, aiOff + iStart, mat[ajOff + i] & 0xff, width - iStart);
				}
			}
			for (int i = 0; i < height; i++) {
				int aiOff = i * width;
				JavaSystem.Arraycopy(mat, aiOff, sqmatA, i * len, len);
				constant[i] = mat[aiOff + len];
			}
			return r8;
		}
		finally {
			// mat is the transposed augmented matrix in row-major form;
			// every cell is secret-correlated (derived from F2 and rhs).
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(mat, unchecked((byte)(0)));
		}
	}

	private static void BackSubstituteGF256(byte[] constant, byte[] sqRowMatA, int len) {
		byte[] column = new byte[len];
		try {
			for (int i = len - 1; i > 0; i--) {
				for (int j = 0; j < i; j++) {
					column[j] = sqRowMatA[j * len + i];
				}
				int c = constant[i] & 0xff;
				for (int j = 0; j < i; j++) {
					constant[j] ^= (byte)GF256Aes.Mul(column[j] & 0xff, c);
				}
			}
		}
		finally {
			// column holds extracted secret-correlated values from sqRowMatA.
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(column, unchecked((byte)(0)));
		}
	}

	private static int GaussianElimGF16(byte[] sqmatA, byte[] constant, int len) {
		// Internal mat is row-major with len columns + 1 augmented column,
		// packed at 4 bits per element. We allocate one byte per element here
		// for simplicity; the row-echelon form will be re-packed at the end.
		int height = len;
		byte[] mat = new byte[height * (len + 1)];
		try {
			for (int i = 0; i < height; i++) {
				int aiOff = i * (len + 1);
				for (int j = 0; j < height; j++) {
					mat[aiOff + j] = (byte)GF.GetEle16(sqmatA, j * len + i);
				}
				mat[aiOff + len] = (byte)GF.GetEle16(constant, i);
			}
			int r8 = 1;
			for (int i = 0; i < height; i++) {
				int aiOff = i * (len + 1);
				for (int j = i + 1; j < height; j++) {
					int ajOff = j * (len + 1);
					int condition = 1 - GF.IsNonzero16(mat[aiOff + i] & 0xf);
					int mask = -(condition & 1);
					for (int kk = i; kk <= len; kk++) {
						mat[aiOff + kk] ^= (byte)((sbyte)mat[ajOff + kk] & mask);
					}
				}
				int pivot = mat[aiOff + i] & 0xf;
				r8 &= GF.IsNonzero16(pivot);
				int inv = Gf16.Inv(pivot);
				for (int kk = i; kk <= len; kk++) {
					mat[aiOff + kk] = (byte)Gf16.Mul(mat[aiOff + kk] & 0xf, inv);
				}
				for (int j = i + 1; j < height; j++) {
					int ajOff = j * (len + 1);
					// No `if (scalar != 0)` guard: scalar is the leading
					// coefficient of a secret-derived row, so branching on its
					// zero-ness leaks one bit of timing per sub-diagonal row per
					// pivot. GF16.mul returns 0 for a zero scalar, so the
					// unconditional madd is functionally identical. Matches the
					// reference gf16mat_gauss_elim_row_echolen, which calls
					// gf16v_madd unconditionally (src/ref/blas_matrix_ref.c).
					int scalar = mat[ajOff + i] & 0xf;
					for (int kk = i; kk <= len; kk++) {
						mat[ajOff + kk] ^= (byte)Gf16.Mul(mat[aiOff + kk] & 0xf, scalar);
					}
				}
			}
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(sqmatA, unchecked((byte)(0)));
			for (int i = 0; i < height; i++) {
				int aiOff = i * (len + 1);
				for (int j = 0; j < len; j++) {
					GF.SetEle16(sqmatA, i * len + j, mat[aiOff + j] & 0xf);
				}
				GF.SetEle16(constant, i, mat[aiOff + len] & 0xf);
			}
			return r8;
		}
		finally {
			// mat holds the augmented matrix in unpacked form — every byte
			// is a secret-correlated nibble. Scrub before drop.
			global::Org.BouncyCastle.Sharpen.Arrays.Fill(mat, unchecked((byte)(0)));
		}
	}

	private static void BackSubstituteGF16(byte[] constant, byte[] sqRowMatA, int len) {
		for (int i = len - 1; i > 0; i--) {
			int c = GF.GetEle16(constant, i);
			for (int j = 0; j < i; j++) {
				int v = GF.GetEle16(sqRowMatA, j * len + i);
				int currentJ = GF.GetEle16(constant, j);
				GF.SetEle16(constant, j, currentJ ^ Gf16.Mul(v, c));
			}
		}
	}

	// -------------- AES-128-CTR public-inputs PRNG -----------------------
	private static byte[] AesCtrPrng(byte[] key16, int outLen) {
		return AesCtrPrng(key16, 0, outLen);
	}

	/// <summary>
	/// AES-128-CTR PRNG matching pqov's <c>prng_publicinputs_t</c>.
	/// Key, nonce (zero), and output are all public ("public inputs") — the
	/// key <c>pk_seed</c> is part of the compressed public key and the
	/// output is <c>P1 || P2</c>, the public coefficients of the
	/// public-key polynomial. No secret data flows through this function, so
	/// encrypting in place into <c>out</c> is safe (no need to scrub a
	/// scratch buffer).
	/// </summary>
	private static byte[] AesCtrPrng(byte[] keySrc, int keyOff, int outLen) {
		AesEngine aes = new AesEngine();
		byte[] key16;
		if (keyOff == 0 && keySrc.Length == 16) {
			key16 = keySrc;
		}
		else {
			key16 = new byte[16];
			JavaSystem.Arraycopy(keySrc, keyOff, key16, 0, 16);
		}
		aes.Init(true, new KeyParameter(key16));
		byte[] @out = new byte[outLen];
		byte[] counterBlock = new byte[16];
		// The reference packs the counter big-endian into the last 4 bytes
		// of the AES input block; the first 12 bytes are the zero nonce.
		int counter = 0;
		int written = 0;
		// Full 16-byte blocks: encrypt directly into the destination — avoids
		// per-block 16-byte scratch allocations (pkP1+pkP2 is ~2.4 MB for
		// uov-V, i.e. ~150k blocks per keygen). The branch on `written + 16
		// <= outLen` depends only on the algorithm parameter set, not on any
		// secret material.
		while (written + 16 <= outLen) {
			Pack.IntToBigEndian(counter, counterBlock, 12);
			aes.ProcessBlock(counterBlock, 0, @out, written);
			written += 16;
			counter++;
		}
		// Trailing partial block, if any.
		if (written < outLen) {
			Pack.IntToBigEndian(counter, counterBlock, 12);
			byte[] block = new byte[16];
			aes.ProcessBlock(counterBlock, 0, block, 0);
			JavaSystem.Arraycopy(block, 0, @out, written, outLen - written);
		}
		return @out;
	}

	private static byte[] Shake256(byte[] input, int outLen) {
		ShakeDigest s = new ShakeDigest(256);
		s.BlockUpdate(input, 0, input.Length);
		byte[] @out = new byte[outLen];
		s.OutputFinal(@out, 0, outLen);
		return @out;
	}
}
