namespace Org.BouncyCastle.Pqc.Crypto.Newhope;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;

/// <summary>
/// This implementation is based heavily on the C reference implementation from https://cryptojedi.org/crypto/index.shtml.
/// </summary>
internal partial class NewHope {
	private const bool STATISTICAL_TEST = false;

	public const int AGREEMENT_SIZE = 32;

	public const int POLY_SIZE = Params.N;

	public const int SENDA_BYTES = Params.POLY_BYTES + Params.SEED_BYTES;

	public const int SENDB_BYTES = Params.POLY_BYTES + Params.REC_BYTES;

	public static void Keygen(SecureRandom rand, byte[] send, short[] sk) {
		byte[] seed = new byte[Params.SEED_BYTES];
		rand.NextBytes(seed);
		Sha3(seed);
		// don't expose RNG output
		short[] a = new short[Params.N];
		GenerateA(a, seed);
		byte[] noiseSeed = new byte[32];
		rand.NextBytes(noiseSeed);
		Poly.GetNoise(sk, noiseSeed, unchecked((byte)(0)));
		Poly.ToNTT(sk);
		short[] e = new short[Params.N];
		Poly.GetNoise(e, noiseSeed, unchecked((byte)(1)));
		Poly.ToNTT(e);
		short[] r = new short[Params.N];
		Poly.PointWise(a, sk, r);
		short[] pk = new short[Params.N];
		Poly.Add(r, e, pk);
		EncodeA(send, pk, seed);
	}

	public static void SharedB(SecureRandom rand, byte[] sharedKey, byte[] send, byte[] received) {
		if (received.Length != SENDA_BYTES) {
			throw new System.ArgumentException("'received' has invalid length");
		}
		short[] pkA = new short[Params.N];
		byte[] seed = new byte[Params.SEED_BYTES];
		DecodeA(pkA, seed, received);
		short[] a = new short[Params.N];
		GenerateA(a, seed);
		byte[] noiseSeed = new byte[32];
		rand.NextBytes(noiseSeed);
		short[] sp = new short[Params.N];
		Poly.GetNoise(sp, noiseSeed, unchecked((byte)(0)));
		Poly.ToNTT(sp);
		short[] ep = new short[Params.N];
		Poly.GetNoise(ep, noiseSeed, unchecked((byte)(1)));
		Poly.ToNTT(ep);
		short[] bp = new short[Params.N];
		Poly.PointWise(a, sp, bp);
		Poly.Add(bp, ep, bp);
		short[] v = new short[Params.N];
		Poly.PointWise(pkA, sp, v);
		Poly.FromNTT(v);
		short[] epp = new short[Params.N];
		Poly.GetNoise(epp, noiseSeed, unchecked((byte)(2)));
		Poly.Add(v, epp, v);
		short[] c = new short[Params.N];
		ErrorCorrection.HelpRec(c, v, noiseSeed, unchecked((byte)(3)));
		EncodeB(send, bp, c);
		ErrorCorrection.Rec(sharedKey, v, c);
		if (!STATISTICAL_TEST) {
			Sha3(sharedKey);
		}
	}

	public static void SharedA(byte[] sharedKey, short[] sk, byte[] received) {
		if (received.Length != SENDB_BYTES) {
			throw new System.ArgumentException("'received' has invalid length");
		}
		short[] bp = new short[Params.N];
		short[] c = new short[Params.N];
		DecodeB(bp, c, received);
		short[] v = new short[Params.N];
		Poly.PointWise(sk, bp, v);
		Poly.FromNTT(v);
		ErrorCorrection.Rec(sharedKey, v, c);
		if (!STATISTICAL_TEST) {
			Sha3(sharedKey);
		}
	}

	internal static void DecodeA(short[] pk, byte[] seed, byte[] r) {
		Poly.FromBytes(pk, r);
		JavaSystem.Arraycopy(r, Params.POLY_BYTES, seed, 0, Params.SEED_BYTES);
	}

	internal static void DecodeB(short[] b, short[] c, byte[] r) {
		Poly.FromBytes(b, r);
		for (int i = 0; i < Params.N / 4; ++i) {
			int j = 4 * i;
			int ri = r[Params.POLY_BYTES + i] & 0xFF;
			c[j + 0] = (short)(ri & 0x03);
			c[j + 1] = (short)((ri >>> 2) & 0x03);
			c[j + 2] = (short)((ri >>> 4) & 0x03);
			c[j + 3] = (short)(ri >>> 6);
		}
	}

	internal static void EncodeA(byte[] r, short[] pk, byte[] seed) {
		Poly.ToBytes(r, pk);
		JavaSystem.Arraycopy(seed, 0, r, Params.POLY_BYTES, Params.SEED_BYTES);
	}

	internal static void EncodeB(byte[] r, short[] b, short[] c) {
		Poly.ToBytes(r, b);
		for (int i = 0; i < Params.N / 4; ++i) {
			int j = 4 * i;
			r[Params.POLY_BYTES + i] = (byte)(c[j] | (c[j + 1] << 2) | (c[j + 2] << 4) | (c[j + 3] << 6));
		}
	}

	internal static void GenerateA(short[] a, byte[] seed) {
		Poly.Uniform(a, seed);
	}

	internal static void Sha3(byte[] sharedKey) {
		Sha3Digest d = new Sha3Digest(256);
		d.BlockUpdate(sharedKey, 0, 32);
		d.DoFinal(sharedKey, 0);
	}
}
