namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class WotsPlus {
	private readonly SphincsPlusEngine engine;

	private readonly int w;

	internal WotsPlus(SphincsPlusEngine engine) {
		this.engine = engine;
		this.w = this.engine.WOTS_W;
	}

	internal virtual byte[] PKGen(byte[] skSeed, byte[] pkSeed, Adrs paramAdrs) {
		Adrs wotspkADRS = new Adrs(paramAdrs);
		// copy address to create OTS public key address
		byte[][] tmp = new byte[engine.WOTS_LEN][];
		for (int i = 0; i < engine.WOTS_LEN; i++) {
			Adrs adrs = new Adrs(paramAdrs);
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WOTS_PRF)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(paramAdrs.GetKeyPairAddress())))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			byte[] sk = engine.PRF(pkSeed, skSeed, adrs);
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WOTS_HASH)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(paramAdrs.GetKeyPairAddress())))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			tmp[i] = Chain(sk, 0, w - 1, pkSeed, adrs);
		}
		wotspkADRS.SetTypeAndClear(unchecked((uint)(Adrs.WOTS_PK)));
		wotspkADRS.SetKeyPairAddress(unchecked((uint)(unchecked((int)(paramAdrs.GetKeyPairAddress())))));
		return engine.T_l(pkSeed, wotspkADRS, Arrays.Concatenate(tmp));
	}

	// #Input: Input string X, start index i, number of steps s, public seed PK.seed, address ADRS
	// #Output: value of F iterated s times on X
	internal virtual byte[] Chain(byte[] X, int i, int s, byte[] pkSeed, Adrs adrs) {
		if (s == 0) {
			return Arrays.Clone(X);
		}
		if ((i + s) > (this.w - 1)) {
			return null;
		}
		byte[] result = X;
		for (int j = 0; j < s; ++j) {
			adrs.SetHashAddress(unchecked((uint)(i + j)));
			result = engine.F(pkSeed, adrs, result);
		}
		return result;
	}

	// #Input: Message M, secret seed SK.seed, public seed PK.seed, address ADRS
	// #Output: WOTS+ signature sig
	public virtual byte[] Sign(byte[] M, byte[] skSeed, byte[] pkSeed, Adrs paramAdrs) {
		Adrs adrs = new Adrs(paramAdrs);
		int[] msg = new int[engine.WOTS_LEN];
		// convert message to base w
		BaseW(M, 0, w, msg, 0, engine.WOTS_LEN1);
		// compute checksum
		int csum = 0;
		for (int i = 0; i < engine.WOTS_LEN1; i++) {
			csum += w - 1 - msg[i];
		}
		// convert csum to base w
		if ((engine.WOTS_LOGW % 8) != 0) {
			csum = csum << (8 - ((engine.WOTS_LEN2 * engine.WOTS_LOGW) % 8));
		}
		int len_2_bytes = (engine.WOTS_LEN2 * engine.WOTS_LOGW + 7) / 8;
		byte[] csum_bytes = Pack.IntToBigEndian(csum);
		BaseW(csum_bytes, 4 - len_2_bytes, w, msg, engine.WOTS_LEN1, engine.WOTS_LEN2);
		byte[][] sig = new byte[engine.WOTS_LEN][];
		for (int i = 0; i < engine.WOTS_LEN; i++) {
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WOTS_PRF)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(paramAdrs.GetKeyPairAddress())))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			byte[] sk = engine.PRF(pkSeed, skSeed, adrs);
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WOTS_HASH)));
			adrs.SetKeyPairAddress(unchecked((uint)(unchecked((int)(paramAdrs.GetKeyPairAddress())))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			sig[i] = Chain(sk, 0, msg[i], pkSeed, adrs);
		}
		return Arrays.Concatenate(sig);
	}

	//
	// Input: len_X-byte string X, int w, output length out_len
	// Output: out_len int array basew
	internal virtual void BaseW(byte[] X, int XOff, int w, int[] output, int outOff, int outLen) {
		int total = 0;
		int bits = 0;
		for (int consumed = 0; consumed < outLen; consumed++) {
			if (bits == 0) {
				total = (sbyte)X[XOff++];
				bits += 8;
			}
			bits -= engine.WOTS_LOGW;
			output[outOff++] = ((total >>> bits) & (w - 1));
		}
	}

	public virtual byte[] PKFromSig(byte[] sig, byte[] M, byte[] pkSeed, Adrs adrs) {
		Adrs wotspkADRS = new Adrs(adrs);
		int[] msg = new int[engine.WOTS_LEN];
		// convert message to base w
		BaseW(M, 0, w, msg, 0, engine.WOTS_LEN1);
		// compute checksum
		int csum = 0;
		for (int i = 0; i < engine.WOTS_LEN1; i++) {
			csum += w - 1 - msg[i];
		}
		// convert csum to base w
		csum = csum << (8 - ((engine.WOTS_LEN2 * engine.WOTS_LOGW) % 8));
		int len_2_bytes = (engine.WOTS_LEN2 * engine.WOTS_LOGW + 7) / 8;
		byte[] csum_bytes = Pack.IntToBigEndian(csum);
		BaseW(csum_bytes, 4 - len_2_bytes, w, msg, engine.WOTS_LEN1, engine.WOTS_LEN2);
		byte[] sigI = new byte[engine.N];
		byte[][] tmp = new byte[engine.WOTS_LEN][];
		for (int i = 0; i < engine.WOTS_LEN; i++) {
			adrs.SetChainAddress(unchecked((uint)(i)));
			JavaSystem.Arraycopy(sig, i * engine.N, sigI, 0, engine.N);
			tmp[i] = Chain(sigI, msg[i], w - 1 - msg[i], pkSeed, adrs);
		}
		wotspkADRS.SetTypeAndClear(unchecked((uint)(Adrs.WOTS_PK)));
		wotspkADRS.SetKeyPairAddress(unchecked((uint)(unchecked((int)(adrs.GetKeyPairAddress())))));
		return engine.T_l(pkSeed, wotspkADRS, Arrays.Concatenate(tmp));
	}
}
