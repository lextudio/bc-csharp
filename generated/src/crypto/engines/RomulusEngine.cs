namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using RomulusDigest = Org.BouncyCastle.Crypto.Digests.RomulusDigest;

/*
 * Romulus v1.3, based on the current round 3 submission, https://romulusae.github.io/romulus/
 * Reference C implementation: https://github.com/romulusae/romulus
 * Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/romulus-spec-final.pdf
 */
public partial class RomulusEngine : AeadBaseEngine {
	public partial class RomulusParameters {
		public const int ROMULUS_M = 0;

		public const int ROMULUS_N = 1;

		public const int ROMULUS_T = 2;

		public static readonly RomulusEngine.RomulusParameters RomulusM = new RomulusEngine.RomulusParameters(ROMULUS_M);

		public static readonly RomulusEngine.RomulusParameters RomulusN = new RomulusEngine.RomulusParameters(ROMULUS_N);

		public static readonly RomulusEngine.RomulusParameters RomulusT = new RomulusEngine.RomulusParameters(ROMULUS_T);

		internal readonly int ord;

		internal RomulusParameters(int ord) {
			this.ord = ord;
		}
	}

	private byte[] k;

	private byte[] npub;

	private const int AD_BLK_LEN_HALF = 16;

	private RomulusEngine.IInstance instance;

	private readonly byte[] CNT;

	// Packing of data is done as follows (state[i][j] stands for row i and column j):
	// 0  1  2  3
	// 4  5  6  7
	// 8  9 10 11
	//12 13 14 15
	// 8-bit Sbox
	private static readonly byte[] sbox_8 = new byte[] { unchecked((byte)(0x65)), unchecked((byte)(0x4c)), unchecked((byte)(0x6a)), unchecked((byte)(0x42)), unchecked((byte)(0x4b)), unchecked((byte)(0x63)), unchecked((byte)(0x43)), unchecked((byte)(0x6b)), unchecked((byte)(0x55)), unchecked((byte)(0x75)), unchecked((byte)(0x5a)), unchecked((byte)(0x7a)), unchecked((byte)(0x53)), unchecked((byte)(0x73)), unchecked((byte)(0x5b)), unchecked((byte)(0x7b)), unchecked((byte)(0x35)), unchecked((byte)(0x8c)), unchecked((byte)(0x3a)), unchecked((byte)(0x81)), unchecked((byte)(0x89)), unchecked((byte)(0x33)), unchecked((byte)(0x80)), unchecked((byte)(0x3b)), unchecked((byte)(0x95)), unchecked((byte)(0x25)), unchecked((byte)(0x98)), unchecked((byte)(0x2a)), unchecked((byte)(0x90)), unchecked((byte)(0x23)), unchecked((byte)(0x99)), unchecked((byte)(0x2b)), unchecked((byte)(0xe5)), unchecked((byte)(0xcc)), unchecked((byte)(0xe8)), unchecked((byte)(0xc1)), unchecked((byte)(0xc9)), unchecked((byte)(0xe0)), unchecked((byte)(0xc0)), unchecked((byte)(0xe9)), unchecked((byte)(0xd5)), unchecked((byte)(0xf5)), unchecked((byte)(0xd8)), unchecked((byte)(0xf8)), unchecked((byte)(0xd0)), unchecked((byte)(0xf0)), unchecked((byte)(0xd9)), unchecked((byte)(0xf9)), unchecked((byte)(0xa5)), unchecked((byte)(0x1c)), unchecked((byte)(0xa8)), unchecked((byte)(0x12)), unchecked((byte)(0x1b)), unchecked((byte)(0xa0)), unchecked((byte)(0x13)), unchecked((byte)(0xa9)), unchecked((byte)(0x05)), unchecked((byte)(0xb5)), unchecked((byte)(0x0a)), unchecked((byte)(0xb8)), unchecked((byte)(0x03)), unchecked((byte)(0xb0)), unchecked((byte)(0x0b)), unchecked((byte)(0xb9)), unchecked((byte)(0x32)), unchecked((byte)(0x88)), unchecked((byte)(0x3c)), unchecked((byte)(0x85)), unchecked((byte)(0x8d)), unchecked((byte)(0x34)), unchecked((byte)(0x84)), unchecked((byte)(0x3d)), unchecked((byte)(0x91)), unchecked((byte)(0x22)), unchecked((byte)(0x9c)), unchecked((byte)(0x2c)), unchecked((byte)(0x94)), unchecked((byte)(0x24)), unchecked((byte)(0x9d)), unchecked((byte)(0x2d)), unchecked((byte)(0x62)), unchecked((byte)(0x4a)), unchecked((byte)(0x6c)), unchecked((byte)(0x45)), unchecked((byte)(0x4d)), unchecked((byte)(0x64)), unchecked((byte)(0x44)), unchecked((byte)(0x6d)), unchecked((byte)(0x52)), unchecked((byte)(0x72)), unchecked((byte)(0x5c)), unchecked((byte)(0x7c)), unchecked((byte)(0x54)), unchecked((byte)(0x74)), unchecked((byte)(0x5d)), unchecked((byte)(0x7d)), unchecked((byte)(0xa1)), unchecked((byte)(0x1a)), unchecked((byte)(0xac)), unchecked((byte)(0x15)), unchecked((byte)(0x1d)), unchecked((byte)(0xa4)), unchecked((byte)(0x14)), unchecked((byte)(0xad)), unchecked((byte)(0x02)), unchecked((byte)(0xb1)), unchecked((byte)(0x0c)), unchecked((byte)(0xbc)), unchecked((byte)(0x04)), unchecked((byte)(0xb4)), unchecked((byte)(0x0d)), unchecked((byte)(0xbd)), unchecked((byte)(0xe1)), unchecked((byte)(0xc8)), unchecked((byte)(0xec)), unchecked((byte)(0xc5)), unchecked((byte)(0xcd)), unchecked((byte)(0xe4)), unchecked((byte)(0xc4)), unchecked((byte)(0xed)), unchecked((byte)(0xd1)), unchecked((byte)(0xf1)), unchecked((byte)(0xdc)), unchecked((byte)(0xfc)), unchecked((byte)(0xd4)), unchecked((byte)(0xf4)), unchecked((byte)(0xdd)), unchecked((byte)(0xfd)), unchecked((byte)(0x36)), unchecked((byte)(0x8e)), unchecked((byte)(0x38)), unchecked((byte)(0x82)), unchecked((byte)(0x8b)), unchecked((byte)(0x30)), unchecked((byte)(0x83)), unchecked((byte)(0x39)), unchecked((byte)(0x96)), unchecked((byte)(0x26)), unchecked((byte)(0x9a)), unchecked((byte)(0x28)), unchecked((byte)(0x93)), unchecked((byte)(0x20)), unchecked((byte)(0x9b)), unchecked((byte)(0x29)), unchecked((byte)(0x66)), unchecked((byte)(0x4e)), unchecked((byte)(0x68)), unchecked((byte)(0x41)), unchecked((byte)(0x49)), unchecked((byte)(0x60)), unchecked((byte)(0x40)), unchecked((byte)(0x69)), unchecked((byte)(0x56)), unchecked((byte)(0x76)), unchecked((byte)(0x58)), unchecked((byte)(0x78)), unchecked((byte)(0x50)), unchecked((byte)(0x70)), unchecked((byte)(0x59)), unchecked((byte)(0x79)), unchecked((byte)(0xa6)), unchecked((byte)(0x1e)), unchecked((byte)(0xaa)), unchecked((byte)(0x11)), unchecked((byte)(0x19)), unchecked((byte)(0xa3)), unchecked((byte)(0x10)), unchecked((byte)(0xab)), unchecked((byte)(0x06)), unchecked((byte)(0xb6)), unchecked((byte)(0x08)), unchecked((byte)(0xba)), unchecked((byte)(0x00)), unchecked((byte)(0xb3)), unchecked((byte)(0x09)), unchecked((byte)(0xbb)), unchecked((byte)(0xe6)), unchecked((byte)(0xce)), unchecked((byte)(0xea)), unchecked((byte)(0xc2)), unchecked((byte)(0xcb)), unchecked((byte)(0xe3)), unchecked((byte)(0xc3)), unchecked((byte)(0xeb)), unchecked((byte)(0xd6)), unchecked((byte)(0xf6)), unchecked((byte)(0xda)), unchecked((byte)(0xfa)), unchecked((byte)(0xd3)), unchecked((byte)(0xf3)), unchecked((byte)(0xdb)), unchecked((byte)(0xfb)), unchecked((byte)(0x31)), unchecked((byte)(0x8a)), unchecked((byte)(0x3e)), unchecked((byte)(0x86)), unchecked((byte)(0x8f)), unchecked((byte)(0x37)), unchecked((byte)(0x87)), unchecked((byte)(0x3f)), unchecked((byte)(0x92)), unchecked((byte)(0x21)), unchecked((byte)(0x9e)), unchecked((byte)(0x2e)), unchecked((byte)(0x97)), unchecked((byte)(0x27)), unchecked((byte)(0x9f)), unchecked((byte)(0x2f)), unchecked((byte)(0x61)), unchecked((byte)(0x48)), unchecked((byte)(0x6e)), unchecked((byte)(0x46)), unchecked((byte)(0x4f)), unchecked((byte)(0x67)), unchecked((byte)(0x47)), unchecked((byte)(0x6f)), unchecked((byte)(0x51)), unchecked((byte)(0x71)), unchecked((byte)(0x5e)), unchecked((byte)(0x7e)), unchecked((byte)(0x57)), unchecked((byte)(0x77)), unchecked((byte)(0x5f)), unchecked((byte)(0x7f)), unchecked((byte)(0xa2)), unchecked((byte)(0x18)), unchecked((byte)(0xae)), unchecked((byte)(0x16)), unchecked((byte)(0x1f)), unchecked((byte)(0xa7)), unchecked((byte)(0x17)), unchecked((byte)(0xaf)), unchecked((byte)(0x01)), unchecked((byte)(0xb2)), unchecked((byte)(0x0e)), unchecked((byte)(0xbe)), unchecked((byte)(0x07)), unchecked((byte)(0xb7)), unchecked((byte)(0x0f)), unchecked((byte)(0xbf)), unchecked((byte)(0xe2)), unchecked((byte)(0xca)), unchecked((byte)(0xee)), unchecked((byte)(0xc6)), unchecked((byte)(0xcf)), unchecked((byte)(0xe7)), unchecked((byte)(0xc7)), unchecked((byte)(0xef)), unchecked((byte)(0xd2)), unchecked((byte)(0xf2)), unchecked((byte)(0xde)), unchecked((byte)(0xfe)), unchecked((byte)(0xd7)), unchecked((byte)(0xf7)), unchecked((byte)(0xdf)), unchecked((byte)(0xff)) };

	// Tweakey permutation
	private static readonly byte[] TWEAKEY_P = new byte[] { 9, 15, 8, 13, 10, 14, 12, 11, 0, 1, 2, 3, 4, 5, 6, 7 };

	// round constants
	private static readonly byte[] RC = new byte[] { 0x01, 0x03, 0x07, 0x0F, 0x1F, 0x3E, 0x3D, 0x3B, 0x37, 0x2F, 0x1E, 0x3C, 0x39, 0x33, 0x27, 0x0E, 0x1D, 0x3A, 0x35, 0x2B, 0x16, 0x2C, 0x18, 0x30, 0x21, 0x02, 0x05, 0x0B, 0x17, 0x2E, 0x1C, 0x38, 0x31, 0x23, 0x06, 0x0D, 0x1B, 0x36, 0x2D, 0x1A };

	public RomulusEngine(RomulusEngine.RomulusParameters romulusParameters) {
		KEY_SIZE = IV_SIZE = MAC_SIZE = BlockSize = AADBufferSize = 16;
		CNT = new byte[7];
		switch (romulusParameters.ord) {
		case RomulusEngine.RomulusParameters.ROMULUS_M:
			algorithmName = "Romulus-M";
			instance = new RomulusEngine.RomulusM(this);
			break;
		case RomulusEngine.RomulusParameters.ROMULUS_N:
			algorithmName = "Romulus-N";
			instance = new RomulusEngine.RomulusN(this);
			break;
		case RomulusEngine.RomulusParameters.ROMULUS_T:
			algorithmName = "Romulus-T";
			AADBufferSize = 32;
			instance = new RomulusEngine.RomulusT(this);
			break;
		}
		SetInnerMembers(romulusParameters == RomulusEngine.RomulusParameters.RomulusN ? AeadBaseEngine.ProcessingBufferType.Buffered : AeadBaseEngine.ProcessingBufferType.Immediate, AeadBaseEngine.AadOperatorType.Counter, romulusParameters == RomulusEngine.RomulusParameters.RomulusM ? AeadBaseEngine.DataOperatorType.Stream : AeadBaseEngine.DataOperatorType.Counter);
	}

	internal partial interface IInstance {
		void ProcessFinalBlock(byte[] output, int outOff);

		void ProcessBufferAAD(byte[] input, int inOff);

		void ProcessFinalAAD();

		void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff);

		void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff);

		void Reset();
	}

	internal partial class RomulusM : RomulusEngine.IInstance {
		internal readonly byte[] mac_s = new byte[16];

		internal readonly byte[] mac_CNT = new byte[7];

		internal readonly byte[] s = new byte[16];

		internal int offset;

		internal bool twist = true;

		internal RomulusM(RomulusEngine outer_) {
			this.outer_ = outer_;
		}

		public virtual void ProcessFinalBlock(byte[] output, int outOff) {
			byte w = 48;
			int adlen = outer_.aadOperator.GetLen();
			int mlen = outer_.dataOperator.GetLen() - (outer_.forEncryption ? 0 : outer_.MAC_SIZE);
			byte[] m = ((AeadBaseEngine.StreamDataOperator)outer_.dataOperator).GetBytes();
			int xlen;
			int mOff = 0;
			xlen = mlen;
			if ((adlen & 31) == 0 && adlen != 0) {
				w = unchecked((byte)(w ^ (8)));
			}
			else if ((adlen & 31) < AD_BLK_LEN_HALF) {
				w = unchecked((byte)(w ^ (2)));
			}
			else if ((adlen & 31) != AD_BLK_LEN_HALF) {
				w = unchecked((byte)(w ^ (10)));
			}
			if ((mlen & 31) == 0 && mlen != 0) {
				w = unchecked((byte)(w ^ (4)));
			}
			else if ((mlen & 31) < AD_BLK_LEN_HALF) {
				w = unchecked((byte)(w ^ (1)));
			}
			else if ((mlen & 31) != AD_BLK_LEN_HALF) {
				w = unchecked((byte)(w ^ (5)));
			}
			if (outer_.forEncryption) {
				if ((w & 8) == 0) {
					byte[] Temp = new byte[16];
					int len8 = JavaMath.Min(xlen, AD_BLK_LEN_HALF);
					xlen -= len8;
					outer_.Pad(m, mOff, Temp, AD_BLK_LEN_HALF, len8);
					outer_.Block_cipher(mac_s, outer_.k, Temp, 0, mac_CNT, unchecked((byte)(44)));
					outer_.Lfsr_gf56(mac_CNT);
					mOff += len8;
				}
				else if (mlen == 0) {
					outer_.Lfsr_gf56(mac_CNT);
				}
				while (xlen > 0) {
					offset = mOff;
					xlen = Ad_encryption(m, mOff, mac_s, outer_.k, xlen, mac_CNT);
					mOff = offset;
				}
				outer_.Block_cipher(mac_s, outer_.k, outer_.npub, 0, mac_CNT, w);
				// Tag generation
				outer_.G8A(mac_s, outer_.mac, 0, outer_.MAC_SIZE);
				mOff -= mlen;
			}
			else {
				JavaSystem.Arraycopy(m, mlen, outer_.mac, 0, outer_.MAC_SIZE);
			}
			outer_.Reset_lfsr_gf56(outer_.CNT);
			JavaSystem.Arraycopy(outer_.mac, 0, s, 0, AD_BLK_LEN_HALF);
			// decryption works in a private buffer: the plaintext is released only once the tag verifies
			byte[] dst = outer_.forEncryption ? output : new byte[mlen];
			int dstOff = outer_.forEncryption ? outOff : 0;
			int mauth = dstOff;
			if (mlen > 0) {
				outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(36)));
				while (mlen > AD_BLK_LEN_HALF) {
					mlen = mlen - AD_BLK_LEN_HALF;
					outer_.Rho(m, mOff, dst, dstOff, s, AD_BLK_LEN_HALF);
					dstOff += AD_BLK_LEN_HALF;
					mOff += AD_BLK_LEN_HALF;
					outer_.Lfsr_gf56(outer_.CNT);
					outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(36)));
				}
				outer_.Rho(m, mOff, dst, dstOff, s, mlen);
			}
			if (!outer_.forEncryption) {
				if ((w & 8) == 0) {
					byte[] Temp = new byte[16];
					int len8 = JavaMath.Min(xlen, AD_BLK_LEN_HALF);
					xlen -= len8;
					outer_.Pad(dst, mauth, Temp, AD_BLK_LEN_HALF, len8);
					outer_.Block_cipher(mac_s, outer_.k, Temp, 0, mac_CNT, unchecked((byte)(44)));
					outer_.Lfsr_gf56(mac_CNT);
					mauth += len8;
				}
				else if (mlen == 0) {
					outer_.Lfsr_gf56(mac_CNT);
				}
				while (xlen > 0) {
					offset = mauth;
					xlen = Ad_encryption(dst, mauth, mac_s, outer_.k, xlen, mac_CNT);
					mauth = offset;
				}
				outer_.Block_cipher(mac_s, outer_.k, outer_.npub, 0, mac_CNT, w);
				// Tag generation
				outer_.G8A(mac_s, outer_.mac, 0, outer_.MAC_SIZE);
				JavaSystem.Arraycopy(m, outer_.dataOperator.GetLen() - outer_.MAC_SIZE, outer_.m_buf, 0, outer_.MAC_SIZE);
				outer_.m_bufPos = 0;
				if (Arrays.ConstantTimeAreEqual(outer_.MAC_SIZE, outer_.mac, 0, outer_.m_buf, 0)) {
					JavaSystem.Arraycopy(dst, 0, output, outOff, dst.Length);
				}
				Arrays.Clear(dst);
			}
		}

		internal virtual int Ad_encryption(byte[] A, int AOff, byte[] s, byte[] k, int adlen, byte[] CNT) {
			byte[] T = new byte[16];
			byte[] mp = new byte[16];
			int n = 16;
			int len8;
			len8 = JavaMath.Min(adlen, n);
			adlen -= len8;
			// Rho(S,A) pads an A block and XORs it to the internal state.
			outer_.Pad(A, AOff, mp, n, len8);
			Bytes.XorTo(n, mp, s);
			offset = AOff += len8;
			outer_.Lfsr_gf56(CNT);
			if (adlen != 0) {
				len8 = JavaMath.Min(adlen, n);
				adlen -= len8;
				outer_.Pad(A, AOff, T, n, len8);
				offset = AOff + len8;
				outer_.Block_cipher(s, k, T, 0, CNT, unchecked((byte)(44)));
				outer_.Lfsr_gf56(CNT);
			}
			return adlen;
		}

		public virtual void ProcessBufferAAD(byte[] input, int inOff) {
			if (twist) {
				Bytes.XorTo(outer_.MAC_SIZE, input, inOff, mac_s);
			}
			else {
				outer_.Block_cipher(mac_s, outer_.k, input, inOff, mac_CNT, unchecked((byte)(40)));
			}
			twist = !twist;
			outer_.Lfsr_gf56(mac_CNT);
		}

		public virtual void ProcessFinalAAD() {
			if (outer_.aadOperator.GetLen() == 0) {
				// AD is an empty string
				outer_.Lfsr_gf56(mac_CNT);
			}
			else if (outer_.m_aadPos != 0) {
				Arrays.Fill(outer_.m_aad, outer_.m_aadPos, outer_.BlockSize - 1, unchecked((byte)(0)));
				outer_.m_aad[outer_.BlockSize - 1] = (byte)(outer_.m_aadPos & 0x0f);
				if (twist) {
					Bytes.XorTo(outer_.BlockSize, outer_.m_aad, mac_s);
				}
				else {
					outer_.Block_cipher(mac_s, outer_.k, outer_.m_aad, 0, mac_CNT, unchecked((byte)(40)));
				}
				outer_.Lfsr_gf56(mac_CNT);
			}
			outer_.m_aadPos = 0;
			outer_.m_bufPos = outer_.dataOperator.GetLen();
		}

		public virtual void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
		}

		public virtual void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
		}

		public virtual void Reset() {
			Arrays.Clear(s);
			Arrays.Clear(mac_s);
			outer_.Reset_lfsr_gf56(mac_CNT);
			outer_.Reset_lfsr_gf56(outer_.CNT);
			twist = true;
		}

		internal readonly RomulusEngine outer_;
	}

	internal partial class RomulusN : RomulusEngine.IInstance {
		internal readonly byte[] s;

		internal bool twist;

		internal RomulusN(RomulusEngine outer_) {
			this.outer_ = outer_;
			s = new byte[AD_BLK_LEN_HALF];
		}

		public virtual void ProcessFinalBlock(byte[] output, int outOff) {
			int messegeLen = outer_.dataOperator.GetLen() - (outer_.forEncryption ? 0 : outer_.MAC_SIZE);
			if (messegeLen == 0) {
				outer_.Lfsr_gf56(outer_.CNT);
				outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(0x15)));
			}
			else if (outer_.m_bufPos != 0) {
				int len8 = JavaMath.Min(outer_.m_bufPos, AD_BLK_LEN_HALF);
				outer_.Rho(outer_.m_buf, 0, output, outOff, s, len8);
				outer_.Lfsr_gf56(outer_.CNT);
				outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, outer_.m_bufPos == AD_BLK_LEN_HALF ? unchecked((byte)(0x14)) : unchecked((byte)(0x15)));
			}
			outer_.G8A(s, outer_.mac, 0, outer_.MAC_SIZE);
		}

		public virtual void ProcessBufferAAD(byte[] input, int inOff) {
			if (twist) {
				Bytes.XorTo(AD_BLK_LEN_HALF, input, inOff, s);
			}
			else {
				outer_.Block_cipher(s, outer_.k, input, inOff, outer_.CNT, unchecked((byte)(0x08)));
			}
			outer_.Lfsr_gf56(outer_.CNT);
			twist = !twist;
		}

		public virtual void ProcessFinalAAD() {
			if (outer_.m_aadPos != 0) {
				byte[] mp = new byte[AD_BLK_LEN_HALF];
				int len8 = JavaMath.Min(outer_.m_aadPos, AD_BLK_LEN_HALF);
				outer_.Pad(outer_.m_aad, 0, mp, AD_BLK_LEN_HALF, len8);
				if (twist) {
					Bytes.XorTo(AD_BLK_LEN_HALF, mp, s);
				}
				else {
					outer_.Block_cipher(s, outer_.k, mp, 0, outer_.CNT, unchecked((byte)(0x08)));
				}
				outer_.Lfsr_gf56(outer_.CNT);
			}
			if (outer_.aadOperator.GetLen() == 0) {
				outer_.Lfsr_gf56(outer_.CNT);
				outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(0x1a)));
			}
			else if ((outer_.m_aadPos & 15) != 0) {
				outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(0x1a)));
			}
			else {
				outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(0x18)));
			}
			outer_.Reset_lfsr_gf56(outer_.CNT);
		}

		public virtual void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
			outer_.G8A(s, output, outOff, AD_BLK_LEN_HALF);
			for (int i = 0; i < AD_BLK_LEN_HALF; i++) {
				s[i] ^= input[i + inOff];
				output[i + outOff] ^= input[i + inOff];
			}
			outer_.Lfsr_gf56(outer_.CNT);
			outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(0x04)));
		}

		public virtual void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
			outer_.G8A(s, output, outOff, AD_BLK_LEN_HALF);
			for (int i = 0; i < AD_BLK_LEN_HALF; i++) {
				output[i + outOff] ^= input[i + inOff];
				s[i] ^= output[i + outOff];
			}
			outer_.Lfsr_gf56(outer_.CNT);
			outer_.Block_cipher(s, outer_.k, outer_.npub, 0, outer_.CNT, unchecked((byte)(0x04)));
		}

		public virtual void Reset() {
			Arrays.Clear(s);
			outer_.Reset_lfsr_gf56(outer_.CNT);
			twist = true;
		}

		internal readonly RomulusEngine outer_;
	}

	internal partial class RomulusT : RomulusEngine.IInstance {
		internal readonly byte[] h = new byte[16];

		internal readonly byte[] g = new byte[16];

		internal byte[] Z = new byte[16];

		internal byte[] CNT_Z = new byte[7];

		internal byte[] LR = new byte[32];

		internal byte[] T = new byte[16];

		// Initialization function: KDF
		internal byte[] S = new byte[16];

		public virtual void ProcessFinalBlock(byte[] output, int outOff) {
			int n = 16;
			int messegeLen = outer_.dataOperator.GetLen() - (outer_.forEncryption ? 0 : outer_.MAC_SIZE);
			if (outer_.m_bufPos != 0) {
				int len8 = JavaMath.Min(outer_.m_bufPos, 16);
				JavaSystem.Arraycopy(outer_.npub, 0, S, 0, 16);
				outer_.Block_cipher(S, Z, T, 0, outer_.CNT, unchecked((byte)(64)));
				Bytes.Xor(len8, outer_.m_buf, S, output, outOff);
				JavaSystem.Arraycopy(outer_.npub, 0, S, 0, 16);
				outer_.Lfsr_gf56(outer_.CNT);
				byte[] macIn;
				int macInOff;
				if (outer_.forEncryption) {
					macIn = output;
					macInOff = outOff;
				}
				else {
					macIn = outer_.m_buf;
					macInOff = 0;
				}
				JavaSystem.Arraycopy(macIn, macInOff, outer_.m_aad, outer_.m_aadPos, outer_.m_bufPos);
				Arrays.Fill(outer_.m_aad, outer_.m_aadPos + outer_.m_bufPos, outer_.AADBufferSize - 1, unchecked((byte)(0)));
				outer_.m_aad[outer_.m_aadPos + outer_.BlockSize - 1] = (byte)(outer_.m_bufPos & 0xf);
				if (outer_.m_aadPos == 0) {
					JavaSystem.Arraycopy(outer_.npub, 0, outer_.m_aad, outer_.BlockSize, outer_.BlockSize);
					n = 0;
				}
				RomulusEngine.Hirose_128_128_256(h, g, outer_.m_aad, 0);
				outer_.Lfsr_gf56(CNT_Z);
			}
			else if (outer_.m_aadPos != 0) {
				if (messegeLen > 0) {
					Arrays.Fill(outer_.m_aad, outer_.BlockSize, outer_.AADBufferSize, unchecked((byte)(0)));
				}
				else if (outer_.aadOperator.GetLen() != 0) {
					JavaSystem.Arraycopy(outer_.npub, 0, outer_.m_aad, outer_.m_aadPos, 16);
					n = 0;
					outer_.m_aadPos = 0;
				}
				RomulusEngine.Hirose_128_128_256(h, g, outer_.m_aad, 0);
			}
			else if (messegeLen > 0) {
				Arrays.Fill(outer_.m_aad, 0, outer_.BlockSize, unchecked((byte)(0)));
				JavaSystem.Arraycopy(outer_.npub, 0, outer_.m_aad, outer_.BlockSize, outer_.BlockSize);
				n = 0;
				RomulusEngine.Hirose_128_128_256(h, g, outer_.m_aad, 0);
			}
			if (n == 16) {
				// Pad the nonce and counter
				JavaSystem.Arraycopy(outer_.npub, 0, outer_.m_aad, 0, 16);
				JavaSystem.Arraycopy(outer_.CNT, 0, outer_.m_aad, 16, 7);
				Arrays.Fill(outer_.m_aad, 23, 31, unchecked((byte)(0)));
				outer_.m_aad[31] = unchecked((byte)(23 & 0x1f));
			}
			else {
				JavaSystem.Arraycopy(CNT_Z, 0, outer_.m_aad, 0, 7);
				Arrays.Fill(outer_.m_aad, 7, 31, unchecked((byte)(0)));
				outer_.m_aad[31] = unchecked((byte)(7 & 0x1f));
			}
			h[0] = unchecked((byte)(h[0] ^ (2)));
			RomulusEngine.Hirose_128_128_256(h, g, outer_.m_aad, 0);
			// Assign the output tag
			JavaSystem.Arraycopy(h, 0, LR, 0, 16);
			JavaSystem.Arraycopy(g, 0, LR, 16, 16);
			Arrays.Clear(CNT_Z);
			outer_.Block_cipher(LR, outer_.k, LR, 16, CNT_Z, unchecked((byte)(68)));
			JavaSystem.Arraycopy(LR, 0, outer_.mac, 0, outer_.MAC_SIZE);
		}

		public virtual void ProcessBufferAAD(byte[] input, int inOff) {
			RomulusEngine.Hirose_128_128_256(h, g, input, inOff);
		}

		public virtual void ProcessFinalAAD() {
			// Partial block (or in case there is no partial block we add a 0^2n block
			Arrays.Fill(outer_.m_aad, outer_.m_aadPos, outer_.AADBufferSize - 1, unchecked((byte)(0)));
			if (outer_.m_aadPos >= 16) {
				outer_.m_aad[outer_.AADBufferSize - 1] = (byte)(outer_.m_aadPos & 0xf);
				RomulusEngine.Hirose_128_128_256(h, g, outer_.m_aad, 0);
				outer_.m_aadPos = 0;
			}
			else if ((outer_.m_aadPos >= 0) && (outer_.aadOperator.GetLen() != 0)) {
				outer_.m_aad[outer_.BlockSize - 1] = (byte)(outer_.m_aadPos & 0xf);
				outer_.m_aadPos = outer_.BlockSize;
			}
		}

		internal void ProcessBuffer(byte[] input, int inOff, byte[] output, int outOff) {
			JavaSystem.Arraycopy(outer_.npub, 0, S, 0, 16);
			outer_.Block_cipher(S, Z, T, 0, outer_.CNT, unchecked((byte)(64)));
			Bytes.Xor(AD_BLK_LEN_HALF, S, input, inOff, output, outOff);
			JavaSystem.Arraycopy(outer_.npub, 0, S, 0, 16);
			outer_.Block_cipher(S, Z, T, 0, outer_.CNT, unchecked((byte)(65)));
			JavaSystem.Arraycopy(S, 0, Z, 0, 16);
			outer_.Lfsr_gf56(outer_.CNT);
		}

		internal void ProcessAfterAbsorbCiphertext() {
			if (outer_.m_aadPos == outer_.BlockSize) {
				RomulusEngine.Hirose_128_128_256(h, g, outer_.m_aad, 0);
				outer_.m_aadPos = 0;
			}
			else {
				outer_.m_aadPos = outer_.BlockSize;
			}
			outer_.Lfsr_gf56(CNT_Z);
		}

		public virtual void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
			ProcessBuffer(input, inOff, output, outOff);
			// ipad_256(ipad*_128(A)||ipad*_128(C)||N|| CNT
			JavaSystem.Arraycopy(output, outOff, outer_.m_aad, outer_.m_aadPos, outer_.BlockSize);
			ProcessAfterAbsorbCiphertext();
		}

		public virtual void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
			ProcessBuffer(input, inOff, output, outOff);
			// ipad_256(ipad*_128(A)||ipad*_128(C)||N|| CNT
			JavaSystem.Arraycopy(input, inOff, outer_.m_aad, outer_.m_aadPos, outer_.BlockSize);
			ProcessAfterAbsorbCiphertext();
		}

		public virtual void Reset() {
			Arrays.Clear(h);
			Arrays.Clear(g);
			Arrays.Clear(LR);
			Arrays.Clear(T);
			Arrays.Clear(S);
			Arrays.Clear(CNT_Z);
			outer_.Reset_lfsr_gf56(outer_.CNT);
			JavaSystem.Arraycopy(outer_.npub, 0, Z, 0, outer_.IV_SIZE);
			outer_.Block_cipher(Z, outer_.k, T, 0, CNT_Z, unchecked((byte)(66)));
			outer_.Reset_lfsr_gf56(CNT_Z);
		}

		public RomulusT(RomulusEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly RomulusEngine outer_;
	}

	private static void Skinny_128_384_plus_enc(byte[] input, byte[] userkey) {
		// Flattened SKINNY-128-384+ state and tweakey: the reference's byte[4][4] state and two
		// byte[3][4][4] tweakey arrays become flat byte[16] / byte[48] (cell [r][c] -> [(r<<2)+c],
		// tweakey [t][r][c] -> [t*16 + (r<<2) + c]). This removes the per-block byte[][]/byte[][][]
		// allocations and the 2D/3D pointer-chase, and the index algebra reduces load/store to plain
		// arraycopy. Byte-identical (same cell values, same step order). The TWEAKEY_P cell index
		// (q<<2)|r equals the permutation entry itself, so the gather indexes kc[pos] directly.
		byte[] state = new byte[16];
		byte[] kc = new byte[48];
		byte[] kt = new byte[48];
		int i;
		int j;
		byte tmp;
		JavaSystem.Arraycopy(input, 0, state, 0, 16);
		JavaSystem.Arraycopy(userkey, 0, kc, 0, 48);
		for (int round = 0; round < 40; round++) {
			//SubCell8;
			for (i = 0; i < 16; i++) {
				state[i] = sbox_8[state[i] & 0xFF];
			}
			//AddConstants
			state[0] = unchecked((byte)(state[0] ^ ((RC[round] & 0xf))));
			state[4] = unchecked((byte)(state[4] ^ ((((sbyte)RC[round] >>> 4) & 0x3))));
			state[8] = unchecked((byte)(state[8] ^ (0x2)));
			//AddKey: apply the subtweakey (rows 0..1) to the internal state
			for (i = 0; i < 8; i++) {
				state[i] = unchecked((byte)(state[i] ^ ((sbyte)kc[i] ^ (sbyte)kc[16 + i] ^ (sbyte)kc[32 + i])));
			}
			//application of the TWEAKEY permutation
			for (i = 0; i < 16; i++) {
				int pos = (sbyte)TWEAKEY_P[i];
				kt[i] = kc[pos];
				kt[16 + i] = kc[16 + pos];
				kt[32 + i] = kc[32 + pos];
			}
			// update the subtweakey states with the LFSRs (rows 0..1 only)
			for (i = 0; i < 8; i++) {
				kc[i] = kt[i];
				tmp = kt[16 + i];
				kc[16 + i] = (byte)((((sbyte)tmp << 1) & 0xFE) ^ (((sbyte)tmp >>> 7) & 0x01) ^ (((sbyte)tmp >>> 5) & 0x01));
				tmp = kt[32 + i];
				kc[32 + i] = (byte)((((sbyte)tmp >>> 1) & 0x7F) ^ (((sbyte)tmp << 7) & 0x80) ^ (((sbyte)tmp << 1) & 0x80));
			}
			for (i = 8; i < 16; i++) {
				kc[i] = kt[i];
				kc[16 + i] = kt[16 + i];
				kc[32 + i] = kt[32 + i];
			}
			//ShiftRows(state);
			tmp = state[7];
			state[7] = state[6];
			state[6] = state[5];
			state[5] = state[4];
			state[4] = tmp;
			tmp = state[8];
			state[8] = state[10];
			state[10] = tmp;
			tmp = state[9];
			state[9] = state[11];
			state[11] = tmp;
			tmp = state[12];
			state[12] = state[13];
			state[13] = state[14];
			state[14] = state[15];
			state[15] = tmp;
			//MixColumn(state);
			for (j = 0; j < 4; j++) {
				state[4 + j] ^= state[8 + j];
				state[8 + j] ^= state[j];
				state[12 + j] ^= state[8 + j];
				tmp = state[12 + j];
				state[12 + j] = state[8 + j];
				state[8 + j] = state[4 + j];
				state[4 + j] = state[j];
				state[j] = tmp;
			}
		}
		//The last subtweakey should not be added
		JavaSystem.Arraycopy(state, 0, input, 0, 16);
	}

	// Padding function: pads the byte length of the message mod 16 to the last incomplete block.
	// For complete blocks it returns the same block.
	internal virtual void Pad(byte[] m, int mOff, byte[] mp, int l, int len8) {
		mp[l - 1] = (byte)(len8 & 0x0f);
		JavaSystem.Arraycopy(m, mOff, mp, 0, len8);
	}

	// G(S): writes only the first len bytes of the key stream, never past what the caller will consume
	internal virtual void G8A(byte[] s, byte[] c, int cOff, int len) {
		for (int i = 0; i < len; i++) {
			c[i + cOff] = (byte)(((s[i] & 0xFF) >>> 1) ^ (s[i] & 0x80) ^ ((s[i] & 0x01) << 7));
		}
	}

	// Rho(S,M): pads an M block and outputs S'= M xor S and C = M xor G(S)
	// Inverse-Rho(S,M): pads a C block and outputs S'= C xor G(S) xor S and M = C xor G(S)
	internal virtual void Rho(byte[] m, int mOff, byte[] c, int cOff, byte[] s, int len8) {
		byte[] mp = new byte[16];
		Pad(m, mOff, mp, AD_BLK_LEN_HALF, len8);
		G8A(s, c, cOff, len8);
		if (forEncryption) {
			for (int i = 0; i < AD_BLK_LEN_HALF; i++) {
				s[i] ^= mp[i];
				if (i < len8) {
					c[i + cOff] ^= mp[i];
				}
			}
		}
		else {
			for (int i = 0; i < AD_BLK_LEN_HALF; i++) {
				s[i] ^= mp[i];
				if (i < len8) {
					s[i] ^= c[i + cOff];
					c[i + cOff] ^= mp[i];
				}
			}
		}
	}

	// Applies CNT'=2 * CNT (mod GF(2^56)), where GF(2^56) is defined using the irreducible polynomial
	// x^56 + x^7 + x^4 + x^2 + 1
	internal virtual void Lfsr_gf56(byte[] CNT) {
		byte fb0 = (byte)((CNT[6] & 0xFF) >>> 7);
		CNT[6] = (byte)(((CNT[6] & 0xFF) << 1) | ((CNT[5] & 0xFF) >>> 7));
		CNT[5] = (byte)(((CNT[5] & 0xFF) << 1) | ((CNT[4] & 0xFF) >>> 7));
		CNT[4] = (byte)(((CNT[4] & 0xFF) << 1) | ((CNT[3] & 0xFF) >>> 7));
		CNT[3] = (byte)(((CNT[3] & 0xFF) << 1) | ((CNT[2] & 0xFF) >>> 7));
		CNT[2] = (byte)(((CNT[2] & 0xFF) << 1) | ((CNT[1] & 0xFF) >>> 7));
		CNT[1] = (byte)(((CNT[1] & 0xFF) << 1) | ((CNT[0] & 0xFF) >>> 7));
		if (fb0 == 1) {
			CNT[0] = (byte)(((CNT[0] & 0xFF) << 1) ^ 0x95);
		}
		else {
			CNT[0] = (byte)((CNT[0] & 0xFF) << 1);
		}
	}

	// An interface between Romulus and the underlying TBC
	internal virtual void Block_cipher(byte[] s, byte[] K, byte[] T, int tOff, byte[] CNT, byte D) {
		byte[] KT = new byte[48];
		// Combines the secret key, counter and domain bits to form the full 384-bit tweakey
		JavaSystem.Arraycopy(CNT, 0, KT, 0, 7);
		KT[7] = D;
		JavaSystem.Arraycopy(T, tOff, KT, 16, 16);
		JavaSystem.Arraycopy(K, 0, KT, 32, 16);
		Skinny_128_384_plus_enc(s, KT);
	}

	private void Reset_lfsr_gf56(byte[] CNT) {
		CNT[0] = 0x01;
		Arrays.Fill(CNT, 1, 7, unchecked((byte)(0)));
	}

	public static void Hirose_128_128_256(RomulusDigest.Friend friend, byte[] h, byte[] g, byte[] m, int mOff) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by RomulusDigest");
		}
		Hirose_128_128_256(h, g, m, mOff);
	}

	// The hirose double-block length (DBL) compression function.
	internal static void Hirose_128_128_256(byte[] h, byte[] g, byte[] m, int mOff) {
		byte[] key = new byte[48];
		byte[] hh = new byte[16];
		int i;
		// assign the key for the hirose compresison function
		JavaSystem.Arraycopy(g, 0, key, 0, 16);
		JavaSystem.Arraycopy(h, 0, g, 0, 16);
		JavaSystem.Arraycopy(h, 0, hh, 0, 16);
		g[0] = unchecked((byte)(g[0] ^ (0x01)));
		JavaSystem.Arraycopy(m, mOff, key, 16, 32);
		Skinny_128_384_plus_enc(h, key);
		Skinny_128_384_plus_enc(g, key);
		for (i = 0; i < 16; i++) {
			h[i] ^= hh[i];
			g[i] ^= hh[i];
		}
		g[0] = unchecked((byte)(g[0] ^ (0x01)));
	}

	protected override void Init(byte[] key, byte[] iv) {
		npub = iv;
		k = key;
	}

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal) {
		// State indicates whether we ever received AAD
		FinishAAD1(nextState);
	}

	protected override void ProcessBufferAAD(byte[] input, int inOff) {
		instance.ProcessBufferAAD(input, inOff);
	}

	protected override void ProcessFinalAAD() {
		instance.ProcessFinalAAD();
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		instance.ProcessFinalBlock(output, outOff);
	}

	protected override void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
		instance.ProcessBufferEncrypt(input, inOff, output, outOff);
	}

	protected override void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
		instance.ProcessBufferDecrypt(input, inOff, output, outOff);
	}

	protected override void Reset(bool clearMac) {
		base.Reset(clearMac);
		instance.Reset();
	}
}
