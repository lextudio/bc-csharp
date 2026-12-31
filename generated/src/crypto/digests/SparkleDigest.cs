namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SparkleEngine = Org.BouncyCastle.Crypto.Engines.SparkleEngine;

/// <summary>
/// Sparkle v1.2, based on the current round 3 submission, https://sparkle-lwc.github.io/
/// Reference C implementation: https://github.com/cryptolu/sparkle
/// Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/sparkle-spec-final.pdf
/// </summary>
public partial class SparkleDigest : BufferBaseDigest {
	public partial class Friend {
		internal static readonly SparkleDigest.Friend INSTANCE = new SparkleDigest.Friend();

		internal Friend() {
		}
	}

	public partial class SparkleParameters : Org.BouncyCastle.Sharpen.Enum {
		public static readonly SparkleParameters Esch256 = (SparkleParameters)new SparkleParameters().Init("ESCH256", 0);

		public static readonly SparkleParameters Esch384 = (SparkleParameters)new SparkleParameters().Init("ESCH384", 1);

		private static readonly SparkleParameters[] values_ = { Esch256, Esch384 };

		public static SparkleParameters[] Values() {
			return (SparkleParameters[])values_.Clone();
		}

		public static SparkleParameters ValueOf(string name) {
			return (SparkleParameters)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(SparkleParameters), name);
		}
	}

	private const int RATE_WORDS = 4;

	private readonly int[] state;

	private readonly int SPARKLE_STEPS_SLIM;

	private readonly int SPARKLE_STEPS_BIG;

	private readonly int STATE_WORDS;

	public SparkleDigest(SparkleDigest.SparkleParameters sparkleParameters) : base(BufferBaseDigest.ProcessingBufferType.Buffered, 16) {
		switch (sparkleParameters.Ordinal()) {
		case 0 /* ESCH256 */:
			algorithmName = "ESCH-256";
			DigestSize = 32;
			SPARKLE_STEPS_SLIM = 7;
			SPARKLE_STEPS_BIG = 11;
			STATE_WORDS = 12;
			break;
		case 1 /* ESCH384 */:
			algorithmName = "ESCH-384";
			DigestSize = 48;
			SPARKLE_STEPS_SLIM = 8;
			SPARKLE_STEPS_BIG = 12;
			STATE_WORDS = 16;
			break;
		default:
			throw new System.ArgumentException("Invalid definition of SCHWAEMM instance");
		}
		state = new int[STATE_WORDS];
	}

	protected override void ProcessBytes(byte[] input, int inOff) {
		ProcessBlock(input, inOff, SPARKLE_STEPS_SLIM);
	}

	protected override void Finish(byte[] output, int outOff) {
		// addition of constant M1 or M2 to the state
		if (m_bufPos < BlockSize) {
			state[(STATE_WORDS >> 1) - 1] ^= 1 << 24;
			// padding
			m_buf[m_bufPos++] = unchecked((byte)(0x80));
			Arrays.Fill(m_buf, m_bufPos, BlockSize, unchecked((byte)(0)));
		}
		else {
			state[(STATE_WORDS >> 1) - 1] ^= 1 << 25;
		}
		ProcessBlock(m_buf, 0, SPARKLE_STEPS_BIG);
		Pack.IntToLittleEndian(state, 0, RATE_WORDS, output, outOff);
		if (STATE_WORDS == 16) {
			SparkleEngine.Sparkle_opt16(SparkleDigest.Friend.INSTANCE, state, SPARKLE_STEPS_SLIM);
			Pack.IntToLittleEndian(state, 0, RATE_WORDS, output, outOff + 16);
			SparkleEngine.Sparkle_opt16(SparkleDigest.Friend.INSTANCE, state, SPARKLE_STEPS_SLIM);
			Pack.IntToLittleEndian(state, 0, RATE_WORDS, output, outOff + 32);
		}
		else {
			SparkleEngine.Sparkle_opt12(SparkleDigest.Friend.INSTANCE, state, SPARKLE_STEPS_SLIM);
			Pack.IntToLittleEndian(state, 0, RATE_WORDS, output, outOff + 16);
		}
	}

	public override void Reset() {
		base.Reset();
		Arrays.Fill(state, 0);
	}

	private void ProcessBlock(byte[] buf, int off, int steps) {
		int t0 = Pack.LittleEndianToInt(buf, off);
		int t1 = Pack.LittleEndianToInt(buf, off + 4);
		int t2 = Pack.LittleEndianToInt(buf, off + 8);
		int t3 = Pack.LittleEndianToInt(buf, off + 12);
		// addition of a buffer block to the state
		int tx = ELL(t0 ^ t2);
		int ty = ELL(t1 ^ t3);
		state[0] ^= t0 ^ ty;
		state[1] ^= t1 ^ tx;
		state[2] ^= t2 ^ ty;
		state[3] ^= t3 ^ tx;
		state[4] ^= ty;
		state[5] ^= tx;
		if (STATE_WORDS == 16) {
			state[6] ^= ty;
			state[7] ^= tx;
			SparkleEngine.Sparkle_opt16(SparkleDigest.Friend.INSTANCE, state, steps);
		}
		else {
			SparkleEngine.Sparkle_opt12(SparkleDigest.Friend.INSTANCE, state, steps);
		}
	}

	private static int ELL(int x) {
		return Integers.RotateRight(x, 16) ^ (x & 0xFFFF);
	}
}
