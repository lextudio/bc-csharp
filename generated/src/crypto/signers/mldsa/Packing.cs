namespace Org.BouncyCastle.Crypto.Signers.MLDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

internal partial class Packing {
	internal static byte[] PackPublicKey(PolyVec t1, MLDsaEngine engine) {
		byte[] @out = new byte[engine.CryptoPublicKeyBytes - MLDsaEngine.SeedBytes];
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			JavaSystem.Arraycopy(t1.GetVectorIndex(i).PolyT1Pack(), 0, @out, i * MLDsaEngine.DilithiumPolyT1PackedBytes, MLDsaEngine.DilithiumPolyT1PackedBytes);
		}
		return @out;
	}

	internal static PolyVec UnpackPublicKey(PolyVec t1, byte[] publicKey, MLDsaEngine engine) {
		int i;
		for (i = 0; i < engine.GetDilithiumK(); ++i) {
			t1.GetVectorIndex(i).PolyT1Unpack(Arrays.CopyOfRange(publicKey, i * MLDsaEngine.DilithiumPolyT1PackedBytes, (i + 1) * MLDsaEngine.DilithiumPolyT1PackedBytes));
		}
		return t1;
	}

	internal static byte[][] PackSecretKey(byte[] rho, byte[] tr, byte[] key, PolyVec t0, PolyVec s1, PolyVec s2, MLDsaEngine engine) {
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
		@out[5] = new byte[engine.GetDilithiumK() * MLDsaEngine.DilithiumPolyT0PackedBytes];
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			t0.GetVectorIndex(i).PolyT0Pack(@out[5], i * MLDsaEngine.DilithiumPolyT0PackedBytes);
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
	internal static void UnpackSecretKey(PolyVec t0, PolyVec s1, PolyVec s2, byte[] t0Enc, byte[] s1Enc, byte[] s2Enc, MLDsaEngine engine) {
		for (int i = 0; i < engine.GetDilithiumL(); ++i) {
			s1.GetVectorIndex(i).PolyEtaUnpack(s1Enc, i * engine.GetDilithiumPolyEtaPackedBytes());
		}
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			s2.GetVectorIndex(i).PolyEtaUnpack(s2Enc, i * engine.GetDilithiumPolyEtaPackedBytes());
		}
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			t0.GetVectorIndex(i).PolyT0Unpack(t0Enc, i * MLDsaEngine.DilithiumPolyT0PackedBytes);
		}
	}

	internal static void PackSignature(byte[] sig, PolyVec z, PolyVec h, MLDsaEngine engine) {
		int end = engine.GetDilithiumCTilde();
		for (int i = 0; i < engine.GetDilithiumL(); ++i) {
			z.GetVectorIndex(i).ZPack(sig, end);
			end += engine.GetDilithiumPolyZPackedBytes();
		}
		for (int i = 0; i < engine.GetDilithiumOmega() + engine.GetDilithiumK(); ++i) {
			sig[end + i] = 0;
		}
		int k = 0;
		for (int i = 0; i < engine.GetDilithiumK(); ++i) {
			int[] hiCoeffs = h.GetVectorIndex(i).GetCoeffs();
			for (int j = 0; j < MLDsaEngine.DilithiumN; ++j) {
				if (hiCoeffs[j] != 0) {
					sig[end + k++] = (byte)j;
				}
			}
			sig[end + engine.GetDilithiumOmega() + i] = (byte)k;
		}
	}

	internal static bool UnpackSignature(PolyVec z, PolyVec h, byte[] sig, MLDsaEngine engine) {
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
			int[] hiCoeffs = h.GetVectorIndex(i).GetCoeffs();
			for (j = 0; j < MLDsaEngine.DilithiumN; ++j) {
				hiCoeffs[j] = 0;
			}
			if ((sig[end + engine.GetDilithiumOmega() + i] & 0xFF) < k || (sig[end + engine.GetDilithiumOmega() + i] & 0xFF) > engine.GetDilithiumOmega()) {
				return false;
			}
			for (j = k; j < (sig[end + engine.GetDilithiumOmega() + i] & 0xFF); ++j) {
				if (j > k && (sig[end + j] & 0xFF) <= (sig[end + j - 1] & 0xFF)) {
					return false;
				}
				hiCoeffs[(sig[end + j] & 0xFF)] = 1;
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
