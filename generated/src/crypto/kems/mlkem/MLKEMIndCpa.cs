namespace Org.BouncyCastle.Crypto.Kems.MLKem;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using IXof = Org.BouncyCastle.Crypto.IXof;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class MLKemIndCpa {
	private const int SHAKE128_RATE = 168;

	private const int NUM_MATRIX_BLOCKS = (((12 * MLKemEngine.N / 8) << 12) / MLKemEngine.Q + SHAKE128_RATE) / SHAKE128_RATE;

	private readonly MLKemEngine engine;

	internal MLKemIndCpa(MLKemEngine engine) {
		this.engine = engine;
	}

	/// <summary>Generates IndCpa Key Pair</summary>
	/// <returns>KeyPair where each key is represented as bytes</returns>
	internal virtual byte[][] GenerateKeyPair(byte[] d) {
		int K = engine.K;
		PolyVec secretKey = new PolyVec(K);
		PolyVec e = new PolyVec(K);
		// (p, sigma) <- G(d || k)
		byte[] buf = new byte[2 * MLKemEngine.SymBytes];
		byte[] dK = Arrays.Append(d, (byte)K);
		MLKemEngine.Hash_G(dK, buf);
		Arrays.Clear(dK);
		PolyVec[] matrixA = new PolyVec[K];
		for (int i = 0; i < K; i++) {
			matrixA[i] = new PolyVec(K);
		}
		GenerateMatrixA(matrixA, buf, false);
		ShakeDigest xof = new ShakeDigest(256, CryptoServicePurpose.Internal);
		byte nonce = 0;
		if (engine.Eta1 == 2) {
			for (int i = 0; i < K; i++) {
				secretKey.GetVectorIndex(i).GetNoiseEta2(xof, buf, MLKemEngine.SymBytes, nonce++);
			}
			for (int i = 0; i < K; i++) {
				e.GetVectorIndex(i).GetNoiseEta2(xof, buf, MLKemEngine.SymBytes, nonce++);
			}
		}
		else {
			for (int i = 0; i < K; i++) {
				secretKey.GetVectorIndex(i).GetNoiseEta3(xof, buf, MLKemEngine.SymBytes, nonce++);
			}
			for (int i = 0; i < K; i++) {
				e.GetVectorIndex(i).GetNoiseEta3(xof, buf, MLKemEngine.SymBytes, nonce++);
			}
		}
		secretKey.PolyVecNtt();
		e.PolyVecNttUnreduced();
		PolyVec publicKey = new PolyVec(K);
		PolyVec.MulCache secretKeyCache = secretKey.DoMulCache();
		for (int i = 0; i < K; i++) {
			PolyVec.PointwiseAccumulate(publicKey.GetVectorIndex(i), matrixA[i], secretKeyCache);
			publicKey.GetVectorIndex(i).RemovePlantardFactor();
		}
		secretKeyCache.Clear();
		publicKey.AddPoly(e);
		publicKey.ReducePoly();
		byte[][] keyPair = new byte[][] { PackPublicKey(publicKey, buf), PackSecretKey(secretKey) };
		// buf holds the noise seed sigma
		Arrays.Clear(buf);
		secretKey.Clear();
		e.Clear();
		return keyPair;
	}

	internal virtual void Decrypt(byte[] secretKey, byte[] cipherText, byte[] m) {
		int K = engine.K;
		PolyVec bp = new PolyVec(K);
		PolyVec skpv = new PolyVec(K);
		Poly v = new Poly();
		Poly mp = new Poly();
		UnpackCipherText(bp, v, cipherText, 0);
		UnpackSecretKey(skpv, secretKey);
		bp.PolyVecNttUnreduced();
		PolyVec.PointwiseAccumulate(mp, skpv, bp.DoMulCache());
		mp.PolyInverseNtt();
		mp.Subtract(v);
		mp.Reduce();
		mp.ToMsg(m);
		skpv.Clear();
		mp.Clear();
	}

	internal virtual byte[] Encrypt(byte[] pk, int pkOff, byte[] msg, int msgOff, byte[] coins, int coinsOff) {
		int K = engine.K;
		byte nonce = unchecked((byte)(0));
		PolyVec sp = new PolyVec(K);
		PolyVec pkpv = new PolyVec(K);
		PolyVec ep = new PolyVec(K);
		PolyVec bp = new PolyVec(K);
		Poly errorPoly = new Poly();
		Poly v = new Poly();
		Poly k = new Poly();
		byte[] seed = UnpackPublicKey(pkpv, pk, pkOff);
		k.FromMsg(msg, msgOff);
		PolyVec[] matrixATransposed = new PolyVec[engine.K];
		for (int i = 0; i < K; i++) {
			matrixATransposed[i] = new PolyVec(K);
		}
		GenerateMatrixA(matrixATransposed, seed, true);
		ShakeDigest xof = new ShakeDigest(256, CryptoServicePurpose.Internal);
		if (engine.Eta1 == 2) {
			for (int i = 0; i < K; i++) {
				sp.GetVectorIndex(i).GetNoiseEta2(xof, coins, coinsOff, nonce++);
			}
		}
		else {
			for (int i = 0; i < K; i++) {
				sp.GetVectorIndex(i).GetNoiseEta3(xof, coins, coinsOff, nonce++);
			}
		}
		for (int i = 0; i < K; i++) {
			ep.GetVectorIndex(i).GetNoiseEta2(xof, coins, coinsOff, nonce++);
		}
		errorPoly.GetNoiseEta2(xof, coins, coinsOff, nonce);
		sp.PolyVecNttUnreduced();
		PolyVec.MulCache spCache = sp.DoMulCache();
		for (int i = 0; i < K; i++) {
			PolyVec.PointwiseAccumulate(bp.GetVectorIndex(i), matrixATransposed[i], spCache);
		}
		PolyVec.PointwiseAccumulate(v, pkpv, spCache);
		spCache.Clear();
		bp.PolyVecInverseNtt();
		v.PolyInverseNtt();
		bp.AddPoly(ep);
		v.Add(errorPoly);
		v.Add(k);
		// bp and v are in [-1667, 3331]: the inverse NTT's [-(q + 1) / 2, q / 2], an error in [-2, 2] and,
		// for v, a message coefficient of 0 or (q + 1) / 2. Every compression gives the same result there as
		// on the coefficients mod q (CompressTest), so they are not reduced first.
		byte[] cipherText = PackCipherText(bp, v);
		// the uncompressed bp and v carry more of sp, the errors and the message than the ciphertext does
		sp.Clear();
		ep.Clear();
		errorPoly.Clear();
		k.Clear();
		bp.Clear();
		v.Clear();
		return cipherText;
	}

	private byte[] PackCipherText(PolyVec b, Poly v) {
		int polyVecCompressedBytes = engine.PolyVecCompressedBytes;
		byte[] outBuf = new byte[engine.CipherTextBytes];
		b.CompressPolyVec(outBuf, 0);
		byte[] compressedPoly;
		if (engine.K == 4) {
			compressedPoly = v.CompressPoly160();
		}
		else {
			compressedPoly = v.CompressPoly128();
		}
		JavaSystem.Arraycopy(compressedPoly, 0, outBuf, polyVecCompressedBytes, engine.PolyCompressedBytes);
		return outBuf;
	}

	private void UnpackCipherText(PolyVec b, Poly v, byte[] cBuf, int cOff) {
		b.DecompressPolyVec(cBuf, cOff);
		cOff += engine.PolyVecCompressedBytes;
		if (engine.K == 4) {
			v.DecompressPoly160(cBuf, cOff);
		}
		else {
			v.DecompressPoly128(cBuf, cOff);
		}
	}

	internal virtual byte[] PackPublicKey(PolyVec publicKeyPolyVec, byte[] seed) {
		int indCpaPublicKeyBytes = engine.PublicKeyBytes;
		int polyVecBytes = engine.PolyVecBytes;
		byte[] buf = new byte[indCpaPublicKeyBytes];
		publicKeyPolyVec.ToBytes(buf, 0);
		JavaSystem.Arraycopy(seed, 0, buf, polyVecBytes, MLKemEngine.SymBytes);
		return buf;
	}

	internal virtual byte[] UnpackPublicKey(PolyVec publicKeyPolyVec, byte[] pk, int pkOff) {
		int polyVecBytes = engine.PolyVecBytes;
		byte[] outputSeed = new byte[MLKemEngine.SymBytes];
		publicKeyPolyVec.FromBytes(pk, pkOff);
		JavaSystem.Arraycopy(pk, pkOff + polyVecBytes, outputSeed, 0, MLKemEngine.SymBytes);
		return outputSeed;
	}

	internal virtual byte[] PackSecretKey(PolyVec secretKeyPolyVec) {
		byte[] r = new byte[engine.PolyVecBytes];
		secretKeyPolyVec.ToBytes(r, 0);
		return r;
	}

	internal virtual void UnpackSecretKey(PolyVec secretKeyPolyVec, byte[] secretKey) {
		secretKeyPolyVec.FromBytes(secretKey, 0);
	}

	internal virtual void GenerateMatrixA(PolyVec[] aMatrix, byte[] seed, bool transpose) {
		int K = engine.K;
		ShakeDigest xof = new ShakeDigest(128, CryptoServicePurpose.Internal);
		byte[] buf = new byte[NUM_MATRIX_BLOCKS * SHAKE128_RATE + 2];
		for (int i = 0; i < K; i++) {
			for (int j = 0; j < K; j++) {
				xof.Reset();
				xof.BlockUpdate(seed, 0, MLKemEngine.SymBytes);
				if (transpose) {
					xof.Update((byte)i);
					xof.Update((byte)j);
				}
				else {
					xof.Update((byte)j);
					xof.Update((byte)i);
				}
				SampleNtt(xof, aMatrix[i].GetVectorIndex(j), buf);
			}
		}
	}

	/// <summary>
	/// FIPS 203 Algorithm 7 (SampleNTT): fill a with coefficients rejection sampled from the XOF output, read as one
	/// continuous stream. buf must hold at least NUM_MATRIX_BLOCKS * SHAKE128_RATE + 2 bytes.
	/// </summary>
	internal static void SampleNtt(IXof xof, Poly a, byte[] buf) {
		int buflen = NUM_MATRIX_BLOCKS * SHAKE128_RATE;
		xof.Output(buf, 0, buflen);
		int ctr = RejectionSampling(a, 0, MLKemEngine.N, buf, buflen);
		while (ctr < MLKemEngine.N) {
			int off = buflen % 3;
			for (int k = 0; k < off; k++) {
				buf[k] = buf[buflen - off + k];
			}
			xof.Output(buf, off, SHAKE128_RATE);
			buflen = off + SHAKE128_RATE;
			ctr += RejectionSampling(a, ctr, MLKemEngine.N - ctr, buf, buflen);
		}
	}

	/// <summary>
	/// Accept the 12-bit candidates below q into outputBuffer[coeffOff], ..., outputBuffer[coeffOff + len - 1]
	/// and return how many were accepted. Each candidate is written to the next free slot, and the slot is
	/// only taken (ctr advances) if the candidate is below q, so no candidate's acceptance is branched on
	/// directly; about one candidate in five, at random, is rejected. The checks of ctr &lt; len, here and
	/// in the loop condition, still depend on how many candidates were accepted, so the time taken shows
	/// how many candidates were read, though not which were rejected. The matrix is derived from the public
	/// seed rho, so neither is secret. A rejected candidate can be left in slot coeffOff + ctr, which is
	/// still free (ctr &lt; len): the next candidate is written there again, and <c>sampleNtt</c> goes on
	/// until all N slots hold accepted candidates.
	/// </summary>
	private static int RejectionSampling(Poly outputBuffer, int coeffOff, int len, byte[] inpBuf, int inpBufLen) {
		short Q = unchecked((short)MLKemEngine.Q);
		int ctr = 0;
		int pos = 0;
		while (ctr < len && pos + 3 <= inpBufLen) {
			short d1 = (short)(((((short)(inpBuf[pos + 0] & 0xFF)) >> 0) | (((short)(inpBuf[pos + 1] & 0xFF)) << 8)) & 0xFFF);
			short d2 = (short)(((((short)(inpBuf[pos + 1] & 0xFF)) >> 4) | (((short)(inpBuf[pos + 2] & 0xFF)) << 4)) & 0xFFF);
			pos += 3;
			// (d - Q) >>> 31 is 1 if d < Q and 0 otherwise, as 0 <= d < 4096
			outputBuffer.SetCoeffIndex(coeffOff + ctr, d1);
			ctr += (d1 - Q) >>> 31;
			if (ctr < len) {
				outputBuffer.SetCoeffIndex(coeffOff + ctr, d2);
				ctr += (d2 - Q) >>> 31;
			}
		}
		return ctr;
	}
}
