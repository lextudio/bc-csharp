namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class Packing {
	internal static byte[] PackPublicKey(PolyVecK t1, DilithiumEngine engine) {
		byte[] @out = new byte[engine.CryptoPublicKeyBytes - DilithiumEngine.SeedBytes];
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			JavaSystem.Arraycopy(t1.GetVectorIndex(i).PolyT1Pack(), 0, @out, i * DilithiumEngine.DilithiumPolyT1PackedBytes, DilithiumEngine.DilithiumPolyT1PackedBytes);
		}
		return @out;
	}

	internal static PolyVecK UnpackPublicKey(PolyVecK t1, byte[] publicKey, DilithiumEngine engine) {
		int i;
		for (i = 0; i < engine.GetDilithiumK(); ++i) {
			t1.GetVectorIndex(i).PolyT1Unpack(Arrays.CopyOfRange(publicKey, i * DilithiumEngine.DilithiumPolyT1PackedBytes, (i + 1) * DilithiumEngine.DilithiumPolyT1PackedBytes));
		}
		return t1;
	}

	internal static byte[][] PackSecretKey(byte[] rho, byte[] tr, byte[] key, PolyVecK t0, PolyVecL s1, PolyVecK s2, DilithiumEngine engine) {
		byte[][] @out = new byte[6][];
		@out[0] = rho;
		@out[1] = key;
		@out[2] = tr;
		@out[3] = new byte[engine.GetDilithiumL() * engine.GetDilithiumPolyEtaPackedBytes()];
		for (int i = 0; i < engine.GetDilithiumL(); ++i) {
			s1.GetVectorIndex(i).PolyEtaPack(@out[3], i * engine.GetDilithiumPolyEtaPackedBytes());
		}
		@out[4] = new byte[engine.GetDilithiumK() * engine.GetDilithiumPolyEtaPackedBytes()];
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			s2.GetVectorIndex(i).PolyEtaPack(@out[4], i * engine.GetDilithiumPolyEtaPackedBytes());
		}
		@out[5] = new byte[engine.GetDilithiumK() * DilithiumEngine.DilithiumPolyT0PackedBytes];
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			t0.GetVectorIndex(i).PolyT0Pack(@out[5], i * DilithiumEngine.DilithiumPolyT0PackedBytes);
		}
		return @out;
	}

	/*
	 * @param t0
	 * @param s1
	 * @param s2
	 * @param engine
	 * @return Byte matrix where byte[0] = rho, byte[1] = tr, byte[2] = key
	 */
	internal static void UnpackSecretKey(PolyVecK t0, PolyVecL s1, PolyVecK s2, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc, DilithiumEngine engine) {
		for (int i = 0; i < engine.GetDilithiumL(); ++i) {
			s1.GetVectorIndex(i).PolyEtaUnpack(s1Enc, i * engine.GetDilithiumPolyEtaPackedBytes());
		}
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			s2.GetVectorIndex(i).PolyEtaUnpack(s2Enc, i * engine.GetDilithiumPolyEtaPackedBytes());
		}
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			t0.GetVectorIndex(i).PolyT0Unpack(t0Enc, i * DilithiumEngine.DilithiumPolyT0PackedBytes);
		}
	}

	internal static byte[] PackSignature(byte[] c, PolyVecL z, PolyVecK h, DilithiumEngine engine) {
		int i;
		int j;
		int k;
		int end = 0;
		byte[] outBytes = new byte[engine.CryptoBytes];
		JavaSystem.Arraycopy(c, 0, outBytes, 0, engine.GetDilithiumCTilde());
		end += engine.GetDilithiumCTilde();
		for (i = 0; i < engine.GetDilithiumL(); ++i) {
			JavaSystem.Arraycopy(z.GetVectorIndex(i).ZPack(), 0, outBytes, end + i * engine.GetDilithiumPolyZPackedBytes(), engine.GetDilithiumPolyZPackedBytes());
		}
		end += engine.GetDilithiumL() * engine.GetDilithiumPolyZPackedBytes();
		for (i = 0; i < engine.GetDilithiumOmega() + engine.GetDilithiumK(); ++i) {
			outBytes[end + i] = 0;
		}
		k = 0;
		for (i = 0; i < engine.GetDilithiumK(); ++i) {
			for (j = 0; j < DilithiumEngine.DilithiumN; ++j) {
				if (h.GetVectorIndex(i).GetCoeffIndex(j) != 0) {
					outBytes[end + k++] = (byte)j;
				}
			}
			outBytes[end + engine.GetDilithiumOmega() + i] = (byte)k;
		}
		return outBytes;
	}

	internal static bool UnpackSignature(PolyVecL z, PolyVecK h, byte[] sig, DilithiumEngine engine) {
		int i;
		int j;
		int k;
		int end = engine.GetDilithiumCTilde();
		for (i = 0; i < engine.GetDilithiumL(); ++i) {
			z.GetVectorIndex(i).ZUnpack(Arrays.CopyOfRange(sig, end + i * engine.GetDilithiumPolyZPackedBytes(), end + (i + 1) * engine.GetDilithiumPolyZPackedBytes()));
		}
		end += engine.GetDilithiumL() * engine.GetDilithiumPolyZPackedBytes();
		k = 0;
		for (i = 0; i < engine.GetDilithiumK(); ++i) {
			for (j = 0; j < DilithiumEngine.DilithiumN; ++j) {
				h.GetVectorIndex(i).SetCoeffIndex(j, 0);
			}
			if ((sig[end + engine.GetDilithiumOmega() + i] & 0xFF) < k || (sig[end + engine.GetDilithiumOmega() + i] & 0xFF) > engine.GetDilithiumOmega()) {
				return false;
			}
			for (j = k; j < (sig[end + engine.GetDilithiumOmega() + i] & 0xFF); ++j) {
				if (j > k && (sig[end + j] & 0xFF) <= (sig[end + j - 1] & 0xFF)) {
					return false;
				}
				h.GetVectorIndex(i).SetCoeffIndex((sig[end + j] & 0xFF), 1);
			}
			k = (int)(sbyte)sig[end + engine.GetDilithiumOmega() + i];
		}
		for (j = k; j < engine.GetDilithiumOmega(); ++j) {
			if ((sig[end + j] & 0xFF) != 0) {
				return false;
			}
		}
		return true;
	}
}
