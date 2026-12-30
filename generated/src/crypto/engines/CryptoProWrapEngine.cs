namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using GcfbBlockCipher = Org.BouncyCastle.Crypto.Modes.GcfbBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ParametersWithRandom = Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom;
using ParametersWithSBox = Org.BouncyCastle.Crypto.Parameters.ParametersWithSBox;
using ParametersWithUkm = Org.BouncyCastle.Crypto.Parameters.ParametersWithUkm;

public partial class CryptoProWrapEngine : Gost28147WrapEngine {
	public override void Init(bool forWrapping, ICipherParameters param) {
		/*
		 * The random is stripped on both sides of the UKM on purpose: UKM(Random(..)) is the documented
		 * order, and Random(UKM(..)) is the earlier one, kept for existing callers. Not a pattern to copy -
		 * see the org.bouncycastle.crypto.params package documentation. This repeats GOST28147WrapEngine,
		 * whose init is handed a rebuilt UKM(..) with no random, so the unwrapping has to happen here too.
		 */
		if (param is ParametersWithRandom) {
			ParametersWithRandom pr = (ParametersWithRandom)param;
			param = pr.Parameters;
		}
		ParametersWithUkm pU = (ParametersWithUkm)param;
		byte[] sBox = null;
		ICipherParameters inner = pU.Parameters;
		if (inner is ParametersWithRandom) {
			inner = ((ParametersWithRandom)inner).Parameters;
		}
		KeyParameter kParam;
		if (inner is ParametersWithSBox) {
			kParam = (KeyParameter)((ParametersWithSBox)inner).Parameters;
			sBox = ((ParametersWithSBox)inner).GetSBox();
		}
		else {
			kParam = (KeyParameter)inner;
		}
		// diversify a copy - getKey() is the caller's own array
		kParam = new KeyParameter(CryptoProDiversify(Arrays.Clone(kParam.GetKey()), pU.GetUkm(), sBox));
		if (sBox != null) {
			base.Init(forWrapping, new ParametersWithUkm(new ParametersWithSBox(kParam, sBox), pU.GetUkm()));
		}
		else {
			base.Init(forWrapping, new ParametersWithUkm(kParam, pU.GetUkm()));
		}
	}

	/*
	RFC 4357 6.5.  CryptoPro KEK Diversification Algorithm

	Given a random 64-bit UKM and a GOST 28147-89 key K, this algorithm
	creates a new GOST 28147-89 key K(UKM).

	1) Let K[0] = K;
	2) UKM is split into components a[i,j]:
	UKM = a[0]|..|a[7] (a[i] - byte, a[i,0]..a[i,7] - it's bits)
	3) Let i be 0.
	4) K[1]..K[8] are calculated by repeating the following algorithm
	eight times:
	A) K[i] is split into components k[i,j]:
	K[i] = k[i,0]|k[i,1]|..|k[i,7] (k[i,j] - 32-bit integer)
	B) Vector S[i] is calculated:
	S[i] = ((a[i,0]*k[i,0] + ... + a[i,7]*k[i,7]) mod 2^32) |
	(((~a[i,0])*k[i,0] + ... + (~a[i,7])*k[i,7]) mod 2^32);
	C) K[i+1] = encryptCFB (S[i], K[i], K[i])
	D) i = i + 1
	5) Let K(UKM) be K[8].
	 */
	private static byte[] CryptoProDiversify(byte[] K, byte[] ukm, byte[] sBox) {
		for (int i = 0; i != 8; i++) {
			int sOn = 0;
			int sOff = 0;
			for (int j = 0; j != 8; j++) {
				int kj = Pack.LittleEndianToInt(K, j * 4);
				if (BitSet(ukm[i], j)) {
					sOn += kj;
				}
				else {
					sOff += kj;
				}
			}
			byte[] s = new byte[8];
			Pack.IntToLittleEndian(sOn, s, 0);
			Pack.IntToLittleEndian(sOff, s, 4);
			GcfbBlockCipher c = new GcfbBlockCipher(new Gost28147Engine());
			// with no S-box, the engine's default - the one the wrap itself then uses
			ICipherParameters kParam = new KeyParameter(K);
			if (sBox != null) {
				kParam = new ParametersWithSBox(kParam, sBox);
			}
			c.Init(true, new ParametersWithIV(kParam, s));
			c.ProcessBlock(K, 0, K, 0);
			c.ProcessBlock(K, 8, K, 8);
			c.ProcessBlock(K, 16, K, 16);
			c.ProcessBlock(K, 24, K, 24);
		}
		return K;
	}

	private static bool BitSet(byte v, int bitNo) {
		return ((sbyte)v & (1 << bitNo)) != 0;
	}
}
