namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

internal partial class WotsPlus {
	private readonly SlhDsaEngine m_engine;

	private readonly int w;

	internal WotsPlus(SlhDsaEngine engine) {
		this.m_engine = engine;
		this.w = this.m_engine.WotsW;
	}

	internal virtual byte[] PKGen(byte[] skSeed, byte[] pkSeed, Adrs paramAdrs) {
		Adrs wotspkADRS = new Adrs(paramAdrs);
		// copy address to create OTS public key address
		byte[][] tmp = new byte[m_engine.WotsLen][];
		for (int i = 0; i < m_engine.WotsLen; i++) {
			Adrs adrs = new Adrs(paramAdrs);
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WotsPrf)));
			adrs.KeyPairAddress = unchecked((uint)(unchecked((int)(paramAdrs.KeyPairAddress))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			byte[] sk = m_engine.Prf(pkSeed, skSeed, adrs);
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WotsHash)));
			adrs.KeyPairAddress = unchecked((uint)(unchecked((int)(paramAdrs.KeyPairAddress))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			tmp[i] = Chain(sk, 0, w - 1, pkSeed, adrs);
			Arrays.Clear(sk);
		}
		wotspkADRS.SetTypeAndClear(unchecked((uint)(Adrs.WotsPK)));
		wotspkADRS.KeyPairAddress = unchecked((uint)(unchecked((int)(paramAdrs.KeyPairAddress))));
		return m_engine.T_l(pkSeed, wotspkADRS, Arrays.Concatenate(tmp));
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
			byte[] next = m_engine.F(pkSeed, adrs, result);
			if (result != X) {
				// an earlier value of the chain gives every later one
				Arrays.Clear(result);
			}
			result = next;
		}
		return result;
	}

	// #Input: Message M, secret seed SK.seed, public seed PK.seed, address ADRS
	// #Output: WOTS+ signature sig
	public virtual byte[] Sign(byte[] M, byte[] skSeed, byte[] pkSeed, Adrs paramAdrs) {
		Adrs adrs = new Adrs(paramAdrs);
		int[] msg = ChainLengths(M);
		byte[][] sig = new byte[m_engine.WotsLen][];
		for (int i = 0; i < m_engine.WotsLen; i++) {
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WotsPrf)));
			adrs.KeyPairAddress = unchecked((uint)(unchecked((int)(paramAdrs.KeyPairAddress))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			byte[] sk = m_engine.Prf(pkSeed, skSeed, adrs);
			adrs.SetTypeAndClear(unchecked((uint)(Adrs.WotsHash)));
			adrs.KeyPairAddress = unchecked((uint)(unchecked((int)(paramAdrs.KeyPairAddress))));
			adrs.SetChainAddress(unchecked((uint)(i)));
			adrs.SetHashAddress(unchecked((uint)(0)));
			sig[i] = Chain(sk, 0, msg[i], pkSeed, adrs);
			Arrays.Clear(sk);
		}
		return Arrays.Concatenate(sig);
	}

	/// <summary>
	/// The chain lengths for message M: M in base w followed by its checksum in base w (FIPS 205 Algorithms 7
	/// and 8, which must agree on these).
	/// </summary>
	internal virtual int[] ChainLengths(byte[] M) {
		int[] msg = new int[m_engine.WotsLen];
		Base_w(M, 0, w, msg, 0, m_engine.WotsLen1);
		int csum = 0;
		for (int i = 0; i < m_engine.WotsLen1; i++) {
			csum += w - 1 - msg[i];
		}
		// left-align the checksum in the len_2 * lg_w bits it is encoded in; the final mod 8 makes the shift 0,
		// not 8, when those bits fill whole bytes
		int csumBits = m_engine.WotsLen2 * m_engine.WotsLogW;
		csum <<= (8 - (csumBits % 8)) % 8;
		int len_2_bytes = (csumBits + 7) / 8;
		byte[] csum_bytes = Pack.IntToBigEndian(csum);
		Base_w(csum_bytes, 4 - len_2_bytes, w, msg, m_engine.WotsLen1, m_engine.WotsLen2);
		return msg;
	}

	/// <summary>
	/// base_2^b (FIPS 205 Algorithm 4): the first outLen lg_w-bit digits of X, most significant first. Bytes are
	/// read as they are needed, so lg_w need not divide 8.
	/// </summary>
	internal virtual void Base_w(byte[] X, int XOff, int w, int[] output, int outOff, int outLen) {
		int total = 0;
		int bits = 0;
		for (int consumed = 0; consumed < outLen; consumed++) {
			while (bits < m_engine.WotsLogW) {
				total = (total << 8) | (X[XOff++] & 0xff);
				bits += 8;
			}
			bits -= m_engine.WotsLogW;
			output[outOff++] = (total >>> bits) & (w - 1);
		}
	}

	public virtual byte[] PKFromSig(byte[] sig, byte[] M, byte[] pkSeed, Adrs adrs) {
		Adrs wotspkADRS = new Adrs(adrs);
		int[] msg = ChainLengths(M);
		byte[] sigI = new byte[m_engine.N];
		byte[][] tmp = new byte[m_engine.WotsLen][];
		for (int i = 0; i < m_engine.WotsLen; i++) {
			adrs.SetChainAddress(unchecked((uint)(i)));
			JavaSystem.Arraycopy(sig, i * m_engine.N, sigI, 0, m_engine.N);
			tmp[i] = Chain(sigI, msg[i], w - 1 - msg[i], pkSeed, adrs);
		}
		wotspkADRS.SetTypeAndClear(unchecked((uint)(Adrs.WotsPK)));
		wotspkADRS.KeyPairAddress = unchecked((uint)(unchecked((int)(adrs.KeyPairAddress))));
		return m_engine.T_l(pkSeed, wotspkADRS, Arrays.Concatenate(tmp));
	}
}
