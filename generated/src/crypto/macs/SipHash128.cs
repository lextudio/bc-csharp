namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/*
 * Implementation of SipHash with 128 bit output.
 * <p>
 * Based on the {@link SipHash} and the C reference implementation
 * https://github.com/veorq/SipHash.
 */
public partial class SipHash128 : SipHash {
	/*
	 * SipHash128-2-4
	 */
	public SipHash128() {
	}

	/*
	 * SipHash128-c-d
	 *
	 * @param c the number of compression rounds
	 * @param d the number of finalization rounds
	 */
	public SipHash128(int c, int d) : base(c, d) {
	}

	public override string AlgorithmName {
		get {
			return "SipHash128-" + c + "-" + d;
		}
	}

	public override int GetMacSize() {
		return 16;
	}

	public override long DoFinal() {
		throw new System.NotSupportedException("doFinal() is not supported");
	}

	public override int DoFinal(byte[] @out, int outOff) {
		// NOTE: 2 distinct shifts to avoid "64-bit shift" when wordPos == 0
		m >>>= ((7 - wordPos) << 3);
		m >>>= 8;
		m |= (((wordCount << 3) + wordPos) & 0xffL) << 56;
		ProcessMessageWord();
		v2 ^= 0xeeL;
		ApplySipRounds(d);
		long r0 = v0 ^ v1 ^ v2 ^ v3;
		v1 ^= 0xddL;
		ApplySipRounds(d);
		long r1 = v0 ^ v1 ^ v2 ^ v3;
		Reset();
		Pack.LongToLittleEndian(r0, @out, outOff);
		Pack.LongToLittleEndian(r1, @out, outOff + 8);
		return 16;
	}

	public override void Reset() {
		base.Reset();
		v1 ^= 0xeeL;
	}
}
