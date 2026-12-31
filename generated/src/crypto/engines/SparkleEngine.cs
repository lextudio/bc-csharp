namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using SparkleDigest = Org.BouncyCastle.Crypto.Digests.SparkleDigest;

/// <summary>
/// Sparkle v1.2, based on the current round 3 submission, https://sparkle-lwc.github.io/
/// Reference C implementation: https://github.com/cryptolu/sparkle
/// Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/sparkle-spec-final.pdf
/// </summary>
public partial class SparkleEngine : AeadBaseEngine {
	public partial class SparkleParameters : Org.BouncyCastle.Sharpen.Enum {
		public static readonly SparkleParameters Schwaemm128_128 = (SparkleParameters)new SparkleParameters().Init("SCHWAEMM128_128", 0);

		public static readonly SparkleParameters Schwaemm256_128 = (SparkleParameters)new SparkleParameters().Init("SCHWAEMM256_128", 1);

		public static readonly SparkleParameters Schwaemm192_192 = (SparkleParameters)new SparkleParameters().Init("SCHWAEMM192_192", 2);

		public static readonly SparkleParameters Schwaemm256_256 = (SparkleParameters)new SparkleParameters().Init("SCHWAEMM256_256", 3);

		private static readonly SparkleParameters[] values_ = { Schwaemm128_128, Schwaemm256_128, Schwaemm192_192, Schwaemm256_256 };

		public static SparkleParameters[] Values() {
			return (SparkleParameters[])values_.Clone();
		}

		public static SparkleParameters ValueOf(string name) {
			return (SparkleParameters)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(SparkleParameters), name);
		}
	}

	private static readonly int[] RCON = new int[] { unchecked((int)0xB7E15162), unchecked((int)0xBF715880), 0x38B4DA56, 0x324E7738, unchecked((int)0xBB1185EB), 0x4F7C7B57, unchecked((int)0xCFBFA1C8), unchecked((int)0xC2B3293D) };

	private readonly int[] state;

	private readonly int[] k;

	private readonly int[] npub;

	private bool encrypted;

	private readonly int SPARKLE_STEPS_SLIM;

	private readonly int SPARKLE_STEPS_BIG;

	private readonly int KEY_WORDS;

	private readonly int TAG_WORDS;

	private readonly int STATE_WORDS;

	private readonly int RATE_WORDS;

	private readonly int CAP_MASK;

	private readonly int _A0;

	private readonly int _A1;

	private readonly int _M2;

	private readonly int _M3;

	public SparkleEngine(SparkleEngine.SparkleParameters sparkleParameters) {
		int SPARKLE_STATE;
		int SCHWAEMM_TAG_LEN;
		int SPARKLE_CAPACITY;
		int SCHWAEMM_KEY_LEN;
		int SCHWAEMM_NONCE_LEN;
		switch (sparkleParameters.Ordinal()) {
		case 0 /* SCHWAEMM128_128 */:
			SCHWAEMM_KEY_LEN = 128;
			SCHWAEMM_NONCE_LEN = 128;
			SCHWAEMM_TAG_LEN = 128;
			SPARKLE_STATE = 256;
			SPARKLE_CAPACITY = 128;
			SPARKLE_STEPS_SLIM = 7;
			SPARKLE_STEPS_BIG = 10;
			algorithmName = "SCHWAEMM128-128";
			break;
		case 1 /* SCHWAEMM256_128 */:
			SCHWAEMM_KEY_LEN = 128;
			SCHWAEMM_NONCE_LEN = 256;
			SCHWAEMM_TAG_LEN = 128;
			SPARKLE_STATE = 384;
			SPARKLE_CAPACITY = 128;
			SPARKLE_STEPS_SLIM = 7;
			SPARKLE_STEPS_BIG = 11;
			algorithmName = "SCHWAEMM256-128";
			break;
		case 2 /* SCHWAEMM192_192 */:
			SCHWAEMM_KEY_LEN = 192;
			SCHWAEMM_NONCE_LEN = 192;
			SCHWAEMM_TAG_LEN = 192;
			SPARKLE_STATE = 384;
			SPARKLE_CAPACITY = 192;
			SPARKLE_STEPS_SLIM = 7;
			SPARKLE_STEPS_BIG = 11;
			algorithmName = "SCHWAEMM192-192";
			break;
		case 3 /* SCHWAEMM256_256 */:
			SCHWAEMM_KEY_LEN = 256;
			SCHWAEMM_NONCE_LEN = 256;
			SCHWAEMM_TAG_LEN = 256;
			SPARKLE_STATE = 512;
			SPARKLE_CAPACITY = 256;
			SPARKLE_STEPS_SLIM = 8;
			SPARKLE_STEPS_BIG = 12;
			algorithmName = "SCHWAEMM256-256";
			break;
		default:
			throw new System.ArgumentException("Invalid definition of SCHWAEMM instance");
		}
		KEY_WORDS = SCHWAEMM_KEY_LEN >>> 5;
		KEY_SIZE = SCHWAEMM_KEY_LEN >>> 3;
		TAG_WORDS = SCHWAEMM_TAG_LEN >>> 5;
		MAC_SIZE = SCHWAEMM_TAG_LEN >>> 3;
		STATE_WORDS = SPARKLE_STATE >>> 5;
		RATE_WORDS = SCHWAEMM_NONCE_LEN >>> 5;
		IV_SIZE = SCHWAEMM_NONCE_LEN >>> 3;
		int CAP_BRANS = SPARKLE_CAPACITY >>> 6;
		int CAP_WORDS = SPARKLE_CAPACITY >>> 5;
		CAP_MASK = RATE_WORDS > CAP_WORDS ? CAP_WORDS - 1 : -1;
		_A0 = ((((1 << CAP_BRANS))) << 24);
		_A1 = (((1 ^ (1 << CAP_BRANS))) << 24);
		_M2 = (((2 ^ (1 << CAP_BRANS))) << 24);
		_M3 = (((3 ^ (1 << CAP_BRANS))) << 24);
		state = new int[STATE_WORDS];
		k = new int[KEY_WORDS];
		npub = new int[RATE_WORDS];
		AADBufferSize = BlockSize = IV_SIZE;
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Buffered, AeadBaseEngine.AadOperatorType.Default, AeadBaseEngine.DataOperatorType.Default);
	}

	protected override void Init(byte[] key, byte[] iv) {
		Pack.LittleEndianToInt(key, 0, k);
		Pack.LittleEndianToInt(iv, 0, npub);
	}

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal) {
		FinishAAD2(nextState);
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		if (encrypted || m_bufPos > 0) {
			// Encryption of Last Block
			// addition of ant M2 or M3 to the state
			state[STATE_WORDS - 1] ^= ((m_bufPos < IV_SIZE) ? _M2 : _M3);
			// combined Rho and rate-whitening (incl. padding)
			// Rho and rate-whitening for the encryption of the last plaintext block. Since
			// this last block may require padding, it is always copied to a buffer.
			int[] buffer = new int[RATE_WORDS];
			for (int i = 0; i < m_bufPos; ++i) {
				buffer[i >>> 2] |= (m_buf[i] & 0xFF) << ((i & 3) << 3);
			}
			if (m_bufPos < IV_SIZE) {
				if (!forEncryption) {
					int tmp = (m_bufPos & 3) << 3;
					buffer[m_bufPos >>> 2] |= (state[m_bufPos >>> 2] >>> tmp) << tmp;
					tmp = (m_bufPos >>> 2) + 1;
					JavaSystem.Arraycopy(state, tmp, buffer, tmp, RATE_WORDS - tmp);
				}
				buffer[m_bufPos >>> 2] ^= 0x80 << ((m_bufPos & 3) << 3);
			}
			for (int i = 0; i < RATE_WORDS / 2; ++i) {
				int j = i + RATE_WORDS / 2;
				int s_i = state[i];
				int s_j = state[j];
				if (forEncryption) {
					state[i] = s_j ^ buffer[i] ^ state[RATE_WORDS + i];
					state[j] = s_i ^ s_j ^ buffer[j] ^ state[RATE_WORDS + (j & CAP_MASK)];
				}
				else {
					state[i] = s_i ^ s_j ^ buffer[i] ^ state[RATE_WORDS + i];
					state[j] = s_i ^ buffer[j] ^ state[RATE_WORDS + (j & CAP_MASK)];
				}
				buffer[i] ^= s_i;
				buffer[j] ^= s_j;
			}
			for (int i = 0; i < m_bufPos; ++i) {
				output[outOff++] = (byte)(buffer[i >>> 2] >>> ((i & 3) << 3));
			}
			// execute SPARKLE with big number of steps
			Sparkle_opt(state, SPARKLE_STEPS_BIG);
		}
		// add key to the capacity-part of the state
		for (int i = 0; i < KEY_WORDS; i++) {
			state[RATE_WORDS + i] ^= k[i];
		}
		Pack.IntToLittleEndian(state, RATE_WORDS, TAG_WORDS, mac, 0);
	}

	protected override void ProcessBufferAAD(byte[] buffer, int bufOff) {
		for (int i = 0; i < RATE_WORDS / 2; ++i) {
			int j = i + (RATE_WORDS / 2);
			int s_i = state[i];
			int s_j = state[j];
			int d_i = Pack.LittleEndianToInt(buffer, bufOff + (i * 4));
			int d_j = Pack.LittleEndianToInt(buffer, bufOff + (j * 4));
			state[i] = s_j ^ d_i ^ state[RATE_WORDS + i];
			state[j] = s_i ^ s_j ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)];
		}
		Sparkle_opt(state, SPARKLE_STEPS_SLIM);
	}

	protected override void ProcessBufferDecrypt(byte[] buffer, int bufOff, byte[] output, int outOff) {
		for (int i = 0; i < RATE_WORDS / 2; ++i) {
			int j = i + (RATE_WORDS / 2);
			int s_i = state[i];
			int s_j = state[j];
			int d_i = Pack.LittleEndianToInt(buffer, bufOff + (i * 4));
			int d_j = Pack.LittleEndianToInt(buffer, bufOff + (j * 4));
			state[i] = s_i ^ s_j ^ d_i ^ state[RATE_WORDS + i];
			state[j] = s_i ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)];
			Pack.IntToLittleEndian(d_i ^ s_i, output, outOff + (i * 4));
			Pack.IntToLittleEndian(d_j ^ s_j, output, outOff + (j * 4));
		}
		Sparkle_opt(state, SPARKLE_STEPS_SLIM);
		encrypted = true;
	}

	protected override void ProcessBufferEncrypt(byte[] buffer, int bufOff, byte[] output, int outOff) {
		for (int i = 0; i < RATE_WORDS / 2; ++i) {
			int j = i + (RATE_WORDS / 2);
			int s_i = state[i];
			int s_j = state[j];
			int d_i = Pack.LittleEndianToInt(buffer, bufOff + (i * 4));
			int d_j = Pack.LittleEndianToInt(buffer, bufOff + (j * 4));
			state[i] = s_j ^ d_i ^ state[RATE_WORDS + i];
			state[j] = s_i ^ s_j ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)];
			Pack.IntToLittleEndian(d_i ^ s_i, output, outOff + (i * 4));
			Pack.IntToLittleEndian(d_j ^ s_j, output, outOff + (j * 4));
		}
		Sparkle_opt(state, SPARKLE_STEPS_SLIM);
		encrypted = true;
	}

	protected override void ProcessFinalAAD() {
		// addition of constant A0 or A1 to the state
		if (m_aadPos < BlockSize) {
			state[STATE_WORDS - 1] ^= _A0;
			// padding
			m_aad[m_aadPos++] = unchecked((byte)(0x80));
			Arrays.Fill(m_aad, m_aadPos, BlockSize, unchecked((byte)(0)));
		}
		else {
			state[STATE_WORDS - 1] ^= _A1;
		}
		for (int i = 0; i < RATE_WORDS / 2; ++i) {
			int j = i + (RATE_WORDS / 2);
			int s_i = state[i];
			int s_j = state[j];
			int d_i = Pack.LittleEndianToInt(m_aad, i * 4);
			int d_j = Pack.LittleEndianToInt(m_aad, j * 4);
			state[i] = s_j ^ d_i ^ state[RATE_WORDS + i];
			state[j] = s_i ^ s_j ^ d_j ^ state[RATE_WORDS + (j & CAP_MASK)];
		}
		Sparkle_opt(state, SPARKLE_STEPS_BIG);
	}

	protected override void Reset(bool clearMac) {
		encrypted = false;
		// The Initialize function loads nonce and key into the state and executes the
		// SPARKLE permutation with the big number of steps.
		// load nonce into the rate-part of the state
		JavaSystem.Arraycopy(npub, 0, state, 0, RATE_WORDS);
		// load key into the capacity-part of the sate
		JavaSystem.Arraycopy(k, 0, state, RATE_WORDS, KEY_WORDS);
		Sparkle_opt(state, SPARKLE_STEPS_BIG);
		base.Reset(clearMac);
	}

	private static int ELL(int x) {
		return Integers.RotateRight(x, 16) ^ (x & 0xFFFF);
	}

	private static void Sparkle_opt(int[] state, int steps) {
		switch (state.Length) {
		case 8:
			Sparkle_opt8(state, steps);
			break;
		case 12:
			Sparkle_opt12(state, steps);
			break;
		case 16:
			Sparkle_opt16(state, steps);
			break;
		default:
			throw new System.InvalidOperationException();
		}
	}

	internal static void Sparkle_opt8(int[] state, int steps) {
		int s00 = state[0];
		int s01 = state[1];
		int s02 = state[2];
		int s03 = state[3];
		int s04 = state[4];
		int s05 = state[5];
		int s06 = state[6];
		int s07 = state[7];
		for (int step = 0; step < steps; ++step) {
			// Add round ant
			s01 ^= RCON[step & 7];
			s03 ^= step;
			// ARXBOX layer
			{
				int rc = RCON[0];
				s00 += Integers.RotateRight(s01, 31);
				s01 ^= Integers.RotateRight(s00, 24);
				s00 ^= rc;
				s00 += Integers.RotateRight(s01, 17);
				s01 ^= Integers.RotateRight(s00, 17);
				s00 ^= rc;
				s00 += s01;
				s01 ^= Integers.RotateRight(s00, 31);
				s00 ^= rc;
				s00 += Integers.RotateRight(s01, 24);
				s01 ^= Integers.RotateRight(s00, 16);
				s00 ^= rc;
			}
			{
				int rc = RCON[1];
				s02 += Integers.RotateRight(s03, 31);
				s03 ^= Integers.RotateRight(s02, 24);
				s02 ^= rc;
				s02 += Integers.RotateRight(s03, 17);
				s03 ^= Integers.RotateRight(s02, 17);
				s02 ^= rc;
				s02 += s03;
				s03 ^= Integers.RotateRight(s02, 31);
				s02 ^= rc;
				s02 += Integers.RotateRight(s03, 24);
				s03 ^= Integers.RotateRight(s02, 16);
				s02 ^= rc;
			}
			{
				int rc = RCON[2];
				s04 += Integers.RotateRight(s05, 31);
				s05 ^= Integers.RotateRight(s04, 24);
				s04 ^= rc;
				s04 += Integers.RotateRight(s05, 17);
				s05 ^= Integers.RotateRight(s04, 17);
				s04 ^= rc;
				s04 += s05;
				s05 ^= Integers.RotateRight(s04, 31);
				s04 ^= rc;
				s04 += Integers.RotateRight(s05, 24);
				s05 ^= Integers.RotateRight(s04, 16);
				s04 ^= rc;
			}
			{
				int rc = RCON[3];
				s06 += Integers.RotateRight(s07, 31);
				s07 ^= Integers.RotateRight(s06, 24);
				s06 ^= rc;
				s06 += Integers.RotateRight(s07, 17);
				s07 ^= Integers.RotateRight(s06, 17);
				s06 ^= rc;
				s06 += s07;
				s07 ^= Integers.RotateRight(s06, 31);
				s06 ^= rc;
				s06 += Integers.RotateRight(s07, 24);
				s07 ^= Integers.RotateRight(s06, 16);
				s06 ^= rc;
			}
			// Linear layer
			int t02 = ELL(s00 ^ s02);
			int t13 = ELL(s01 ^ s03);
			int u00 = s00 ^ s04;
			int u01 = s01 ^ s05;
			int u02 = s02 ^ s06;
			int u03 = s03 ^ s07;
			s04 = s00;
			s05 = s01;
			s06 = s02;
			s07 = s03;
			s00 = u02 ^ t13;
			s01 = u03 ^ t02;
			s02 = u00 ^ t13;
			s03 = u01 ^ t02;
		}
		state[0] = s00;
		state[1] = s01;
		state[2] = s02;
		state[3] = s03;
		state[4] = s04;
		state[5] = s05;
		state[6] = s06;
		state[7] = s07;
	}

	internal static void Sparkle_opt12(int[] state, int steps) {
		int s00 = state[0];
		int s01 = state[1];
		int s02 = state[2];
		int s03 = state[3];
		int s04 = state[4];
		int s05 = state[5];
		int s06 = state[6];
		int s07 = state[7];
		int s08 = state[8];
		int s09 = state[9];
		int s10 = state[10];
		int s11 = state[11];
		for (int step = 0; step < steps; ++step) {
			// Add round ant
			s01 ^= RCON[step & 7];
			s03 ^= step;
			// ARXBOX layer
			{
				int rc = RCON[0];
				s00 += Integers.RotateRight(s01, 31);
				s01 ^= Integers.RotateRight(s00, 24);
				s00 ^= rc;
				s00 += Integers.RotateRight(s01, 17);
				s01 ^= Integers.RotateRight(s00, 17);
				s00 ^= rc;
				s00 += s01;
				s01 ^= Integers.RotateRight(s00, 31);
				s00 ^= rc;
				s00 += Integers.RotateRight(s01, 24);
				s01 ^= Integers.RotateRight(s00, 16);
				s00 ^= rc;
			}
			{
				int rc = RCON[1];
				s02 += Integers.RotateRight(s03, 31);
				s03 ^= Integers.RotateRight(s02, 24);
				s02 ^= rc;
				s02 += Integers.RotateRight(s03, 17);
				s03 ^= Integers.RotateRight(s02, 17);
				s02 ^= rc;
				s02 += s03;
				s03 ^= Integers.RotateRight(s02, 31);
				s02 ^= rc;
				s02 += Integers.RotateRight(s03, 24);
				s03 ^= Integers.RotateRight(s02, 16);
				s02 ^= rc;
			}
			{
				int rc = RCON[2];
				s04 += Integers.RotateRight(s05, 31);
				s05 ^= Integers.RotateRight(s04, 24);
				s04 ^= rc;
				s04 += Integers.RotateRight(s05, 17);
				s05 ^= Integers.RotateRight(s04, 17);
				s04 ^= rc;
				s04 += s05;
				s05 ^= Integers.RotateRight(s04, 31);
				s04 ^= rc;
				s04 += Integers.RotateRight(s05, 24);
				s05 ^= Integers.RotateRight(s04, 16);
				s04 ^= rc;
			}
			{
				int rc = RCON[3];
				s06 += Integers.RotateRight(s07, 31);
				s07 ^= Integers.RotateRight(s06, 24);
				s06 ^= rc;
				s06 += Integers.RotateRight(s07, 17);
				s07 ^= Integers.RotateRight(s06, 17);
				s06 ^= rc;
				s06 += s07;
				s07 ^= Integers.RotateRight(s06, 31);
				s06 ^= rc;
				s06 += Integers.RotateRight(s07, 24);
				s07 ^= Integers.RotateRight(s06, 16);
				s06 ^= rc;
			}
			{
				int rc = RCON[4];
				s08 += Integers.RotateRight(s09, 31);
				s09 ^= Integers.RotateRight(s08, 24);
				s08 ^= rc;
				s08 += Integers.RotateRight(s09, 17);
				s09 ^= Integers.RotateRight(s08, 17);
				s08 ^= rc;
				s08 += s09;
				s09 ^= Integers.RotateRight(s08, 31);
				s08 ^= rc;
				s08 += Integers.RotateRight(s09, 24);
				s09 ^= Integers.RotateRight(s08, 16);
				s08 ^= rc;
			}
			{
				int rc = RCON[5];
				s10 += Integers.RotateRight(s11, 31);
				s11 ^= Integers.RotateRight(s10, 24);
				s10 ^= rc;
				s10 += Integers.RotateRight(s11, 17);
				s11 ^= Integers.RotateRight(s10, 17);
				s10 ^= rc;
				s10 += s11;
				s11 ^= Integers.RotateRight(s10, 31);
				s10 ^= rc;
				s10 += Integers.RotateRight(s11, 24);
				s11 ^= Integers.RotateRight(s10, 16);
				s10 ^= rc;
			}
			// Linear layer
			int t024 = ELL(s00 ^ s02 ^ s04);
			int t135 = ELL(s01 ^ s03 ^ s05);
			int u00 = s00 ^ s06;
			int u01 = s01 ^ s07;
			int u02 = s02 ^ s08;
			int u03 = s03 ^ s09;
			int u04 = s04 ^ s10;
			int u05 = s05 ^ s11;
			s06 = s00;
			s07 = s01;
			s08 = s02;
			s09 = s03;
			s10 = s04;
			s11 = s05;
			s00 = u02 ^ t135;
			s01 = u03 ^ t024;
			s02 = u04 ^ t135;
			s03 = u05 ^ t024;
			s04 = u00 ^ t135;
			s05 = u01 ^ t024;
		}
		state[0] = s00;
		state[1] = s01;
		state[2] = s02;
		state[3] = s03;
		state[4] = s04;
		state[5] = s05;
		state[6] = s06;
		state[7] = s07;
		state[8] = s08;
		state[9] = s09;
		state[10] = s10;
		state[11] = s11;
	}

	public static void Sparkle_opt12(SparkleDigest.Friend friend, int[] state, int steps) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by SparkleDigest");
		}
		Sparkle_opt12(state, steps);
	}

	internal static void Sparkle_opt16(int[] state, int steps) {
		//        assert (steps & 1) == 0;
		int s00 = state[0];
		int s01 = state[1];
		int s02 = state[2];
		int s03 = state[3];
		int s04 = state[4];
		int s05 = state[5];
		int s06 = state[6];
		int s07 = state[7];
		int s08 = state[8];
		int s09 = state[9];
		int s10 = state[10];
		int s11 = state[11];
		int s12 = state[12];
		int s13 = state[13];
		int s14 = state[14];
		int s15 = state[15];
		for (int step = 0; step < steps; ++step) {
			// Add round ant
			s01 ^= RCON[step & 7];
			s03 ^= step;
			// ARXBOX layer
			{
				int rc = RCON[0];
				s00 += Integers.RotateRight(s01, 31);
				s01 ^= Integers.RotateRight(s00, 24);
				s00 ^= rc;
				s00 += Integers.RotateRight(s01, 17);
				s01 ^= Integers.RotateRight(s00, 17);
				s00 ^= rc;
				s00 += s01;
				s01 ^= Integers.RotateRight(s00, 31);
				s00 ^= rc;
				s00 += Integers.RotateRight(s01, 24);
				s01 ^= Integers.RotateRight(s00, 16);
				s00 ^= rc;
			}
			{
				int rc = RCON[1];
				s02 += Integers.RotateRight(s03, 31);
				s03 ^= Integers.RotateRight(s02, 24);
				s02 ^= rc;
				s02 += Integers.RotateRight(s03, 17);
				s03 ^= Integers.RotateRight(s02, 17);
				s02 ^= rc;
				s02 += s03;
				s03 ^= Integers.RotateRight(s02, 31);
				s02 ^= rc;
				s02 += Integers.RotateRight(s03, 24);
				s03 ^= Integers.RotateRight(s02, 16);
				s02 ^= rc;
			}
			{
				int rc = RCON[2];
				s04 += Integers.RotateRight(s05, 31);
				s05 ^= Integers.RotateRight(s04, 24);
				s04 ^= rc;
				s04 += Integers.RotateRight(s05, 17);
				s05 ^= Integers.RotateRight(s04, 17);
				s04 ^= rc;
				s04 += s05;
				s05 ^= Integers.RotateRight(s04, 31);
				s04 ^= rc;
				s04 += Integers.RotateRight(s05, 24);
				s05 ^= Integers.RotateRight(s04, 16);
				s04 ^= rc;
			}
			{
				int rc = RCON[3];
				s06 += Integers.RotateRight(s07, 31);
				s07 ^= Integers.RotateRight(s06, 24);
				s06 ^= rc;
				s06 += Integers.RotateRight(s07, 17);
				s07 ^= Integers.RotateRight(s06, 17);
				s06 ^= rc;
				s06 += s07;
				s07 ^= Integers.RotateRight(s06, 31);
				s06 ^= rc;
				s06 += Integers.RotateRight(s07, 24);
				s07 ^= Integers.RotateRight(s06, 16);
				s06 ^= rc;
			}
			{
				int rc = RCON[4];
				s08 += Integers.RotateRight(s09, 31);
				s09 ^= Integers.RotateRight(s08, 24);
				s08 ^= rc;
				s08 += Integers.RotateRight(s09, 17);
				s09 ^= Integers.RotateRight(s08, 17);
				s08 ^= rc;
				s08 += s09;
				s09 ^= Integers.RotateRight(s08, 31);
				s08 ^= rc;
				s08 += Integers.RotateRight(s09, 24);
				s09 ^= Integers.RotateRight(s08, 16);
				s08 ^= rc;
			}
			{
				int rc = RCON[5];
				s10 += Integers.RotateRight(s11, 31);
				s11 ^= Integers.RotateRight(s10, 24);
				s10 ^= rc;
				s10 += Integers.RotateRight(s11, 17);
				s11 ^= Integers.RotateRight(s10, 17);
				s10 ^= rc;
				s10 += s11;
				s11 ^= Integers.RotateRight(s10, 31);
				s10 ^= rc;
				s10 += Integers.RotateRight(s11, 24);
				s11 ^= Integers.RotateRight(s10, 16);
				s10 ^= rc;
			}
			{
				int rc = RCON[6];
				s12 += Integers.RotateRight(s13, 31);
				s13 ^= Integers.RotateRight(s12, 24);
				s12 ^= rc;
				s12 += Integers.RotateRight(s13, 17);
				s13 ^= Integers.RotateRight(s12, 17);
				s12 ^= rc;
				s12 += s13;
				s13 ^= Integers.RotateRight(s12, 31);
				s12 ^= rc;
				s12 += Integers.RotateRight(s13, 24);
				s13 ^= Integers.RotateRight(s12, 16);
				s12 ^= rc;
			}
			{
				int rc = RCON[7];
				s14 += Integers.RotateRight(s15, 31);
				s15 ^= Integers.RotateRight(s14, 24);
				s14 ^= rc;
				s14 += Integers.RotateRight(s15, 17);
				s15 ^= Integers.RotateRight(s14, 17);
				s14 ^= rc;
				s14 += s15;
				s15 ^= Integers.RotateRight(s14, 31);
				s14 ^= rc;
				s14 += Integers.RotateRight(s15, 24);
				s15 ^= Integers.RotateRight(s14, 16);
				s14 ^= rc;
			}
			// Linear layer
			int t0246 = ELL(s00 ^ s02 ^ s04 ^ s06);
			int t1357 = ELL(s01 ^ s03 ^ s05 ^ s07);
			int u00 = s00 ^ s08;
			int u01 = s01 ^ s09;
			int u02 = s02 ^ s10;
			int u03 = s03 ^ s11;
			int u04 = s04 ^ s12;
			int u05 = s05 ^ s13;
			int u06 = s06 ^ s14;
			int u07 = s07 ^ s15;
			s08 = s00;
			s09 = s01;
			s10 = s02;
			s11 = s03;
			s12 = s04;
			s13 = s05;
			s14 = s06;
			s15 = s07;
			s00 = u02 ^ t1357;
			s01 = u03 ^ t0246;
			s02 = u04 ^ t1357;
			s03 = u05 ^ t0246;
			s04 = u06 ^ t1357;
			s05 = u07 ^ t0246;
			s06 = u00 ^ t1357;
			s07 = u01 ^ t0246;
		}
		state[0] = s00;
		state[1] = s01;
		state[2] = s02;
		state[3] = s03;
		state[4] = s04;
		state[5] = s05;
		state[6] = s06;
		state[7] = s07;
		state[8] = s08;
		state[9] = s09;
		state[10] = s10;
		state[11] = s11;
		state[12] = s12;
		state[13] = s13;
		state[14] = s14;
		state[15] = s15;
	}

	public static void Sparkle_opt16(SparkleDigest.Friend friend, int[] state, int steps) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by SparkleDigest");
		}
		Sparkle_opt16(state, steps);
	}
}
