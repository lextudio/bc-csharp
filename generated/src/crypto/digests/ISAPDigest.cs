namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using AsconPermutationFriend = Org.BouncyCastle.Crypto.Engines.AsconPermutationFriend;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// ISAP Hash v2, https://isap.iaik.tugraz.at/
/// https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/isap-spec-final.pdf
/// </summary>
/// <remarks>
/// ISAP Hash v2 with reference to C Reference Impl from: https://github.com/isap-lwc/isap-code-package
/// </remarks>
public partial class IsapDigest : BufferBaseDigest {
	public partial class Friend {
		internal static readonly IsapDigest.Friend INSTANCE = new IsapDigest.Friend();

		internal Friend() {
		}

		internal static IsapDigest.Friend GetFriend(AsconBaseDigest.Friend friend) {
			if (null == friend) {
				throw new System.ArgumentNullException(null, "This method is only for use by AsconBaseDigest");
			}
			return INSTANCE;
		}
	}

	private readonly AsconPermutationFriend.AsconPermutation p;

	public IsapDigest() : base(BufferBaseDigest.ProcessingBufferType.Immediate, 8) {
		p = AsconPermutationFriend.GetAsconPermutation(IsapDigest.Friend.INSTANCE);
		DigestSize = 32;
		algorithmName = "ISAP Hash";
		Reset();
	}

	protected override void ProcessBytes(byte[] input, int inOff) {
		/* absorb */
		p.x0 ^= Pack.BigEndianToLong(input, inOff);
		p.P(12);
	}

	protected override void Finish(byte[] output, int outOff) {
		/* absorb final input block */
		p.x0 ^= 0x80L << ((7 - m_bufPos) << 3);
		while (m_bufPos > 0) {
			p.x0 ^= (m_buf[--m_bufPos] & 0xFFL) << ((7 - m_bufPos) << 3);
		}
		// squeeze
		for (int i = 0; i < 4; ++i) {
			p.P(12);
			Pack.LongToBigEndian(p.x0, output, outOff);
			outOff += 8;
		}
	}

	public override void Reset() {
		base.Reset();
		/* init state */
		p.Set(-1255492011513352131L, -8380609354527731710L, -5437372128236807582L, 4834782570098516968L, 3787428097924915520L);
	}
}
