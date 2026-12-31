namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// Elephant AEAD v2, based on the current round 3 submission, https://www.esat.kuleuven.be/cosic/elephant/
/// Reference C implementation: https://github.com/TimBeyne/Elephant
/// Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/elephant-spec-final.pdf
/// </summary>
public partial class ElephantEngine : AeadBaseEngine {
	public partial class ElephantParameters : Org.BouncyCastle.Sharpen.Enum {
		public static readonly ElephantParameters elephant160 = (ElephantParameters)new ElephantParameters().Init("elephant160", 0);

		public static readonly ElephantParameters elephant176 = (ElephantParameters)new ElephantParameters().Init("elephant176", 1);

		public static readonly ElephantParameters elephant200 = (ElephantParameters)new ElephantParameters().Init("elephant200", 2);

		private static readonly ElephantParameters[] values_ = { elephant160, elephant176, elephant200 };

		public static ElephantParameters[] Values() {
			return (ElephantParameters[])values_.Clone();
		}

		public static ElephantParameters ValueOf(string name) {
			return (ElephantParameters)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(ElephantParameters), name);
		}
	}

	private byte[] npub;

	private byte[] expanded_key;

	private int nb_its;

	private byte[] ad;

	private int adOff;

	private int adlen;

	private readonly byte[] tag_buffer;

	private byte[] previous_mask;

	private byte[] current_mask;

	private byte[] next_mask;

	private readonly byte[] buffer;

	private readonly byte[] previous_outputMessage;

	private readonly ElephantEngine.IPermutation instance;

	public ElephantEngine(ElephantEngine.ElephantParameters parameters) {
		KEY_SIZE = 16;
		IV_SIZE = 12;
		switch (parameters.Ordinal()) {
		case 0 /* elephant160 */:
			BlockSize = 20;
			instance = new ElephantEngine.Dumbo(this);
			MAC_SIZE = 8;
			algorithmName = "Elephant 160 AEAD";
			break;
		case 1 /* elephant176 */:
			BlockSize = 22;
			instance = new ElephantEngine.Jumbo(this);
			algorithmName = "Elephant 176 AEAD";
			MAC_SIZE = 8;
			break;
		case 2 /* elephant200 */:
			BlockSize = 25;
			instance = new ElephantEngine.Delirium(this);
			algorithmName = "Elephant 200 AEAD";
			MAC_SIZE = 16;
			break;
		default:
			throw new System.ArgumentException("Invalid parameter settings for Elephant");
		}
		tag_buffer = new byte[BlockSize];
		previous_mask = new byte[BlockSize];
		current_mask = new byte[BlockSize];
		next_mask = new byte[BlockSize];
		buffer = new byte[BlockSize];
		previous_outputMessage = new byte[BlockSize];
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Immediate, AeadBaseEngine.AadOperatorType.Stream, AeadBaseEngine.DataOperatorType.Counter);
	}

	internal partial interface IPermutation {
		void Permutation(byte[] state);

		void Lfsr_step();
	}

	/// <summary>
	/// The Spongent spread tables depend only on the variant's (nBits, nSBox) -- not on the key,
	/// nonce or any per-engine state -- and are 3 * nSBox * 256 longs (about 120KB for Dumbo,
	/// 135KB for Jumbo). Building them per ElephantEngine instance dominated short-message use
	/// (a fresh engine per 16-byte message measured 2.2x slower than the pre-table code), so they
	/// are built once per variant on first use via the initialization-on-demand holder idiom:
	/// thread-safe without synchronization, and a variant that is never used is never built.
	/// </summary>
	internal sealed partial class SpongentTables {
		internal readonly long[] spreadA;

		internal readonly long[] spreadB;

		internal readonly long[] spreadC;

		internal SpongentTables(int nBits, int nSBox) {
			this.spreadA = new long[nSBox << 8];
			this.spreadB = new long[nSBox << 8];
			this.spreadC = new long[nSBox << 8];
			for (int j = 0; j < nSBox; j++) {
				int @base = j << 3;
				for (int v = 0; v < 256; v++) {
					int sb = ElephantEngine.Spongent.sBoxLayer[v] & 0xFF;
					long a = 0;
					long b = 0;
					long c = 0;
					for (int k = 0; k < 8; k++) {
						if (((sb >>> k) & 1) != 0) {
							int p = @base + k;
							int dst = (p == nBits - 1) ? p : ((p * nBits) >> 2) % (nBits - 1);
							long bit = 1L << (dst & 63);
							switch (dst >>> 6) {
							case 0:
								a ^= bit;
								break;
							case 1:
								b ^= bit;
								break;
							default:
								c ^= bit;
								break;
							}
						}
					}
					int idx = @base << 5 | v;
					// (j<<8)|v  ==  (j<<8) + v
					spreadA[idx] = a;
					spreadB[idx] = b;
					spreadC[idx] = c;
				}
			}
		}
	}

	internal sealed partial class DumboTables {
		internal static readonly ElephantEngine.SpongentTables INSTANCE = new ElephantEngine.SpongentTables(160, 20);
	}

	internal sealed partial class JumboTables {
		internal static readonly ElephantEngine.SpongentTables INSTANCE = new ElephantEngine.SpongentTables(176, 22);
	}

	internal abstract partial class Spongent : ElephantEngine.IPermutation {
		internal readonly byte lfsrIV;

		internal readonly int nRounds;

		internal readonly int nBits;

		internal readonly int nSBox;

		internal static readonly byte[] sBoxLayer = new byte[] { unchecked((byte)(0xee)), unchecked((byte)(0xed)), unchecked((byte)(0xeb)), unchecked((byte)(0xe0)), unchecked((byte)(0xe2)), unchecked((byte)(0xe1)), unchecked((byte)(0xe4)), unchecked((byte)(0xef)), unchecked((byte)(0xe7)), unchecked((byte)(0xea)), unchecked((byte)(0xe8)), unchecked((byte)(0xe5)), unchecked((byte)(0xe9)), unchecked((byte)(0xec)), unchecked((byte)(0xe3)), unchecked((byte)(0xe6)), unchecked((byte)(0xde)), unchecked((byte)(0xdd)), unchecked((byte)(0xdb)), unchecked((byte)(0xd0)), unchecked((byte)(0xd2)), unchecked((byte)(0xd1)), unchecked((byte)(0xd4)), unchecked((byte)(0xdf)), unchecked((byte)(0xd7)), unchecked((byte)(0xda)), unchecked((byte)(0xd8)), unchecked((byte)(0xd5)), unchecked((byte)(0xd9)), unchecked((byte)(0xdc)), unchecked((byte)(0xd3)), unchecked((byte)(0xd6)), unchecked((byte)(0xbe)), unchecked((byte)(0xbd)), unchecked((byte)(0xbb)), unchecked((byte)(0xb0)), unchecked((byte)(0xb2)), unchecked((byte)(0xb1)), unchecked((byte)(0xb4)), unchecked((byte)(0xbf)), unchecked((byte)(0xb7)), unchecked((byte)(0xba)), unchecked((byte)(0xb8)), unchecked((byte)(0xb5)), unchecked((byte)(0xb9)), unchecked((byte)(0xbc)), unchecked((byte)(0xb3)), unchecked((byte)(0xb6)), unchecked((byte)(0x0e)), unchecked((byte)(0x0d)), unchecked((byte)(0x0b)), unchecked((byte)(0x00)), unchecked((byte)(0x02)), unchecked((byte)(0x01)), unchecked((byte)(0x04)), unchecked((byte)(0x0f)), unchecked((byte)(0x07)), unchecked((byte)(0x0a)), unchecked((byte)(0x08)), unchecked((byte)(0x05)), unchecked((byte)(0x09)), unchecked((byte)(0x0c)), unchecked((byte)(0x03)), unchecked((byte)(0x06)), unchecked((byte)(0x2e)), unchecked((byte)(0x2d)), unchecked((byte)(0x2b)), unchecked((byte)(0x20)), unchecked((byte)(0x22)), unchecked((byte)(0x21)), unchecked((byte)(0x24)), unchecked((byte)(0x2f)), unchecked((byte)(0x27)), unchecked((byte)(0x2a)), unchecked((byte)(0x28)), unchecked((byte)(0x25)), unchecked((byte)(0x29)), unchecked((byte)(0x2c)), unchecked((byte)(0x23)), unchecked((byte)(0x26)), unchecked((byte)(0x1e)), unchecked((byte)(0x1d)), unchecked((byte)(0x1b)), unchecked((byte)(0x10)), unchecked((byte)(0x12)), unchecked((byte)(0x11)), unchecked((byte)(0x14)), unchecked((byte)(0x1f)), unchecked((byte)(0x17)), unchecked((byte)(0x1a)), unchecked((byte)(0x18)), unchecked((byte)(0x15)), unchecked((byte)(0x19)), unchecked((byte)(0x1c)), unchecked((byte)(0x13)), unchecked((byte)(0x16)), unchecked((byte)(0x4e)), unchecked((byte)(0x4d)), unchecked((byte)(0x4b)), unchecked((byte)(0x40)), unchecked((byte)(0x42)), unchecked((byte)(0x41)), unchecked((byte)(0x44)), unchecked((byte)(0x4f)), unchecked((byte)(0x47)), unchecked((byte)(0x4a)), unchecked((byte)(0x48)), unchecked((byte)(0x45)), unchecked((byte)(0x49)), unchecked((byte)(0x4c)), unchecked((byte)(0x43)), unchecked((byte)(0x46)), unchecked((byte)(0xfe)), unchecked((byte)(0xfd)), unchecked((byte)(0xfb)), unchecked((byte)(0xf0)), unchecked((byte)(0xf2)), unchecked((byte)(0xf1)), unchecked((byte)(0xf4)), unchecked((byte)(0xff)), unchecked((byte)(0xf7)), unchecked((byte)(0xfa)), unchecked((byte)(0xf8)), unchecked((byte)(0xf5)), unchecked((byte)(0xf9)), unchecked((byte)(0xfc)), unchecked((byte)(0xf3)), unchecked((byte)(0xf6)), unchecked((byte)(0x7e)), unchecked((byte)(0x7d)), unchecked((byte)(0x7b)), unchecked((byte)(0x70)), unchecked((byte)(0x72)), unchecked((byte)(0x71)), unchecked((byte)(0x74)), unchecked((byte)(0x7f)), unchecked((byte)(0x77)), unchecked((byte)(0x7a)), unchecked((byte)(0x78)), unchecked((byte)(0x75)), unchecked((byte)(0x79)), unchecked((byte)(0x7c)), unchecked((byte)(0x73)), unchecked((byte)(0x76)), unchecked((byte)(0xae)), unchecked((byte)(0xad)), unchecked((byte)(0xab)), unchecked((byte)(0xa0)), unchecked((byte)(0xa2)), unchecked((byte)(0xa1)), unchecked((byte)(0xa4)), unchecked((byte)(0xaf)), unchecked((byte)(0xa7)), unchecked((byte)(0xaa)), unchecked((byte)(0xa8)), unchecked((byte)(0xa5)), unchecked((byte)(0xa9)), unchecked((byte)(0xac)), unchecked((byte)(0xa3)), unchecked((byte)(0xa6)), unchecked((byte)(0x8e)), unchecked((byte)(0x8d)), unchecked((byte)(0x8b)), unchecked((byte)(0x80)), unchecked((byte)(0x82)), unchecked((byte)(0x81)), unchecked((byte)(0x84)), unchecked((byte)(0x8f)), unchecked((byte)(0x87)), unchecked((byte)(0x8a)), unchecked((byte)(0x88)), unchecked((byte)(0x85)), unchecked((byte)(0x89)), unchecked((byte)(0x8c)), unchecked((byte)(0x83)), unchecked((byte)(0x86)), unchecked((byte)(0x5e)), unchecked((byte)(0x5d)), unchecked((byte)(0x5b)), unchecked((byte)(0x50)), unchecked((byte)(0x52)), unchecked((byte)(0x51)), unchecked((byte)(0x54)), unchecked((byte)(0x5f)), unchecked((byte)(0x57)), unchecked((byte)(0x5a)), unchecked((byte)(0x58)), unchecked((byte)(0x55)), unchecked((byte)(0x59)), unchecked((byte)(0x5c)), unchecked((byte)(0x53)), unchecked((byte)(0x56)), unchecked((byte)(0x9e)), unchecked((byte)(0x9d)), unchecked((byte)(0x9b)), unchecked((byte)(0x90)), unchecked((byte)(0x92)), unchecked((byte)(0x91)), unchecked((byte)(0x94)), unchecked((byte)(0x9f)), unchecked((byte)(0x97)), unchecked((byte)(0x9a)), unchecked((byte)(0x98)), unchecked((byte)(0x95)), unchecked((byte)(0x99)), unchecked((byte)(0x9c)), unchecked((byte)(0x93)), unchecked((byte)(0x96)), unchecked((byte)(0xce)), unchecked((byte)(0xcd)), unchecked((byte)(0xcb)), unchecked((byte)(0xc0)), unchecked((byte)(0xc2)), unchecked((byte)(0xc1)), unchecked((byte)(0xc4)), unchecked((byte)(0xcf)), unchecked((byte)(0xc7)), unchecked((byte)(0xca)), unchecked((byte)(0xc8)), unchecked((byte)(0xc5)), unchecked((byte)(0xc9)), unchecked((byte)(0xcc)), unchecked((byte)(0xc3)), unchecked((byte)(0xc6)), unchecked((byte)(0x3e)), unchecked((byte)(0x3d)), unchecked((byte)(0x3b)), unchecked((byte)(0x30)), unchecked((byte)(0x32)), unchecked((byte)(0x31)), unchecked((byte)(0x34)), unchecked((byte)(0x3f)), unchecked((byte)(0x37)), unchecked((byte)(0x3a)), unchecked((byte)(0x38)), unchecked((byte)(0x35)), unchecked((byte)(0x39)), unchecked((byte)(0x3c)), unchecked((byte)(0x33)), unchecked((byte)(0x36)), unchecked((byte)(0x6e)), unchecked((byte)(0x6d)), unchecked((byte)(0x6b)), unchecked((byte)(0x60)), unchecked((byte)(0x62)), unchecked((byte)(0x61)), unchecked((byte)(0x64)), unchecked((byte)(0x6f)), unchecked((byte)(0x67)), unchecked((byte)(0x6a)), unchecked((byte)(0x68)), unchecked((byte)(0x65)), unchecked((byte)(0x69)), unchecked((byte)(0x6c)), unchecked((byte)(0x63)), unchecked((byte)(0x66)) };

		// The Spongent round (sBoxLayer + bit-permutation pLayer) is data-independent in its
		// routing: source bit p maps to a fixed destination depending only on (nBits), and the
		// sBox is a fixed byte->byte map. The reference recomputed the pLayer destination with an
		// integer multiply+modulo for every one of the 8*nSBox bits, every round. Instead, fold the
		// sBox and the whole bit-scatter for one source byte into a precomputed spread table:
		// spreadX[(j<<8) | v] holds, for source byte position j carrying value v (pre-sBox), the
		// contribution of sBox[v]'s 8 bits to the destination state, packed into three 64-bit lanes
		// (state bytes 0..7 -> lane A, 8..15 -> lane B, 16..nSBox-1 -> lane C; nSBox<=22 so <=176 bits
		// fit in 3 lanes). A round then becomes nSBox table gathers + 3 XOR-accumulates instead of
		// 8*nSBox per-bit modulo+scatter. Byte-identical by construction (same sBox, same routing,
		// same bit destinations - the lanes are just the byte[] state viewed little-endian 8 bytes
		// at a time). The carry add and lfsr step are applied on the packed lanes / scalar as before.
		internal readonly long[] spreadA;

		internal readonly long[] spreadB;

		internal readonly long[] spreadC;

		internal readonly int lastCarryShift;

		internal Spongent(int nBits, int nSBox, int nRounds, byte lfsrIV, ElephantEngine.SpongentTables tables) {
			this.nRounds = nRounds;
			this.nSBox = nSBox;
			this.lfsrIV = lfsrIV;
			this.nBits = nBits;
			this.lastCarryShift = ((nSBox - 1) - 16) << 3;
			// bit offset of the last state byte within lane C
			this.spreadA = tables.spreadA;
			this.spreadB = tables.spreadB;
			this.spreadC = tables.spreadC;
		}

		public virtual void Permutation(byte[] state) {
			long[] sa = spreadA;
			long[] sb = spreadB;
			long[] sc = spreadC;
			int n = nSBox;
			// pack state into three little-endian lanes (bytes 0..7, 8..15, 16..n-1)
			long s0 = Pack.LittleEndianToLong(state, 0);
			long s1 = Pack.LittleEndianToLong(state, 8);
			long s2 = Pack.LittleEndianToLong_Low(state, 16, n - 16);
			byte IV = lfsrIV;
			for (int i = 0; i < nRounds; i++) {
				/* Add counter values (state[0] ^= IV ; state[n-1] ^= reverse-bits(IV)) */
				s0 ^= (IV & 0xFFL);
				long rev = ((IV & 0x01) << 7) | ((IV & 0x02) << 5) | ((IV & 0x04) << 3) | ((IV & 0x08) << 1) | ((IV & 0x10) >>> 1) | ((IV & 0x20) >>> 3) | ((IV & 0x40) >>> 5) | ((IV & 0x80) >>> 7);
				s2 ^= (rev & 0xFFL) << lastCarryShift;
				IV = (byte)((((sbyte)IV << 1) | (((0x40 & IV) >>> 6) ^ ((0x20 & IV) >>> 5))) & 0x7f);
				/* sBoxLayer + pLayer via precomputed per-byte spread gather */
				long n0 = 0;
				long n1 = 0;
				long n2 = 0;
				for (int j = 0; j < 8; j++) {
					int idx = (j << 8) | (int)(s0 >>> (j << 3)) & 0xFF;
					n0 ^= sa[idx];
					n1 ^= sb[idx];
					n2 ^= sc[idx];
				}
				for (int j = 8; j < 16; j++) {
					int idx = (j << 8) | (int)(s1 >>> ((j - 8) << 3)) & 0xFF;
					n0 ^= sa[idx];
					n1 ^= sb[idx];
					n2 ^= sc[idx];
				}
				for (int j = 16; j < n; j++) {
					int idx = (j << 8) | (int)(s2 >>> ((j - 16) << 3)) & 0xFF;
					n0 ^= sa[idx];
					n1 ^= sb[idx];
					n2 ^= sc[idx];
				}
				s0 = n0;
				s1 = n1;
				s2 = n2;
			}
			Pack.LongToLittleEndian(s0, state, 0);
			Pack.LongToLittleEndian(s1, state, 8);
			Pack.LongToLittleEndian_Low(s2, state, 16, n - 16);
		}

		public abstract void Lfsr_step();
	}

	internal partial class Dumbo : ElephantEngine.Spongent {
		internal Dumbo(ElephantEngine outer_) : base(160, 20, 80, unchecked((byte)(0x75)), ElephantEngine.DumboTables.INSTANCE) {
			this.outer_ = outer_;
		}

		public override void Lfsr_step() {
			outer_.next_mask[outer_.BlockSize - 1] = (byte)((((outer_.current_mask[0] & 0xFF) << 3) | ((outer_.current_mask[0] & 0xFF) >>> 5)) ^ ((outer_.current_mask[3] & 0xFF) << 7) ^ ((outer_.current_mask[13] & 0xFF) >>> 7));
		}

		internal readonly ElephantEngine outer_;
	}

	internal partial class Jumbo : ElephantEngine.Spongent {
		internal Jumbo(ElephantEngine outer_) : base(176, 22, 90, unchecked((byte)(0x45)), ElephantEngine.JumboTables.INSTANCE) {
			this.outer_ = outer_;
		}

		public override void Lfsr_step() {
			outer_.next_mask[outer_.BlockSize - 1] = (byte)((sbyte)outer_.Rotl(outer_.current_mask[0]) ^ ((outer_.current_mask[3] & 0xFF) << 7) ^ ((outer_.current_mask[19] & 0xFF) >>> 7));
		}

		internal readonly ElephantEngine outer_;
	}

	internal partial class Delirium : ElephantEngine.IPermutation {
		internal const int nRounds = 18;

		internal readonly byte[] KeccakRoundConstants = new byte[] { unchecked((byte)(0x01)), unchecked((byte)(0x82)), unchecked((byte)(0x8a)), unchecked((byte)(0x00)), unchecked((byte)(0x8b)), unchecked((byte)(0x01)), unchecked((byte)(0x81)), unchecked((byte)(0x09)), unchecked((byte)(0x8a)), unchecked((byte)(0x88)), unchecked((byte)(0x09)), unchecked((byte)(0x0a)), unchecked((byte)(0x8b)), unchecked((byte)(0x8b)), unchecked((byte)(0x89)), unchecked((byte)(0x03)), unchecked((byte)(0x02)), unchecked((byte)(0x80)) };

		internal readonly int[] KeccakRhoOffsets = new int[] { 0, 1, 6, 4, 3, 4, 4, 6, 7, 4, 3, 2, 3, 1, 7, 1, 5, 7, 5, 0, 2, 2, 5, 0, 6 };

		public virtual void Permutation(byte[] state) {
			for (int i = 0; i < nRounds; i++) {
				KeccakP200Round(state, i);
			}
		}

		public virtual void Lfsr_step() {
			outer_.next_mask[outer_.BlockSize - 1] = (byte)((sbyte)outer_.Rotl(outer_.current_mask[0]) ^ (sbyte)outer_.Rotl(outer_.current_mask[2]) ^ ((sbyte)outer_.current_mask[13] << 1));
		}

		internal void KeccakP200Round(byte[] state, int indexRound) {
			int x;
			int y;
			byte[] tempA = new byte[25];
			//theta
			for (x = 0; x < 5; x++) {
				for (y = 0; y < 5; y++) {
					tempA[x] ^= state[Index(x, y)];
				}
			}
			for (x = 0; x < 5; x++) {
				tempA[x + 5] = (byte)((sbyte)Bytes.RotateLeft(tempA[(x + 1) % 5], 1) ^ (sbyte)tempA[(x + 4) % 5]);
			}
			for (x = 0; x < 5; x++) {
				for (y = 0; y < 5; y++) {
					state[Index(x, y)] ^= tempA[x + 5];
				}
			}
			//rho
			for (x = 0; x < 5; x++) {
				for (y = 0; y < 5; y++) {
					tempA[Index(x, y)] = Bytes.RotateLeft(state[Index(x, y)], KeccakRhoOffsets[Index(x, y)]);
				}
			}
			//pi
			for (x = 0; x < 5; x++) {
				for (y = 0; y < 5; y++) {
					state[Index(y, (2 * x + 3 * y) % 5)] = tempA[Index(x, y)];
				}
			}
			//chi
			for (y = 0; y < 5; y++) {
				for (x = 0; x < 5; x++) {
					tempA[x] = (byte)((sbyte)state[Index(x, y)] ^ ((~(sbyte)state[Index((x + 1) % 5, y)]) & (sbyte)state[Index((x + 2) % 5, y)]));
				}
				for (x = 0; x < 5; x++) {
					state[Index(x, y)] = tempA[x];
				}
			}
			//iota
			state[0] ^= KeccakRoundConstants[indexRound];
			//index(0,0)
		}

		internal int Index(int x, int y) {
			return x + y * 5;
		}

		public Delirium(ElephantEngine outer_) {
			this.outer_ = outer_;
		}

		internal readonly ElephantEngine outer_;
	}

	private byte Rotl(byte b) {
		return (byte)(((sbyte)b << 1) | ((b & 0xFF) >>> 7));
	}

	// State should be BLOCK_SIZE bytes long
	// Note: input may be equal to output
	private void Lfsr_step() {
		instance.Lfsr_step();
		JavaSystem.Arraycopy(current_mask, 1, next_mask, 0, BlockSize - 1);
	}

	protected override void Init(byte[] k, byte[] iv) {
		npub = iv;
		// Storage for the expanded key L
		expanded_key = new byte[BlockSize];
		JavaSystem.Arraycopy(k, 0, expanded_key, 0, KEY_SIZE);
		instance.Permutation(expanded_key);
	}

	protected override void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
		ProcessBuffer(input, inOff, output, outOff, AeadBaseEngine.State.EncData);
		JavaSystem.Arraycopy(output, outOff, previous_outputMessage, 0, BlockSize);
	}

	private void ProcessBuffer(byte[] input, int inOff, byte[] output, int outOff, AeadBaseEngine.State encData) {
		if (m_state == AeadBaseEngine.State.DecInit || m_state == AeadBaseEngine.State.EncInit) {
			ProcessFinalAAD();
		}
		// Compute mask for the next message
		Lfsr_step();
		// Compute ciphertext block
		ComputeCipherBlock(input, inOff, BlockSize, output, outOff);
		if (nb_its > 0) {
			// enough ciphertext
			JavaSystem.Arraycopy(previous_outputMessage, 0, buffer, 0, BlockSize);
			AbsorbCiphertext();
		}
		// If there is any AD left, compute tag for AD block
		if (m_state != encData) {
			AbsorbAAD();
		}
		// Cyclically shift the mask buffers
		// Value of next_mask will be computed in the next iteration
		SwapMasks();
		nb_its++;
	}

	protected override void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
		ProcessBuffer(input, inOff, output, outOff, AeadBaseEngine.State.DecData);
		JavaSystem.Arraycopy(input, inOff, previous_outputMessage, 0, BlockSize);
	}

	private void ComputeCipherBlock(byte[] input, int inOff, int blockSize, byte[] output, int outOff) {
		JavaSystem.Arraycopy(npub, 0, buffer, 0, IV_SIZE);
		Arrays.Fill(buffer, IV_SIZE, BlockSize, unchecked((byte)(0)));
		XorTo(BlockSize, current_mask, next_mask, buffer);
		instance.Permutation(buffer);
		XorTo(BlockSize, current_mask, next_mask, buffer);
		Bytes.XorTo(blockSize, input, inOff, buffer);
		JavaSystem.Arraycopy(buffer, 0, output, outOff, blockSize);
	}

	private void SwapMasks() {
		byte[] temp = previous_mask;
		previous_mask = current_mask;
		current_mask = next_mask;
		next_mask = temp;
	}

	private void AbsorbAAD() {
		ProcessAADBytes(buffer);
		Bytes.XorTo(BlockSize, next_mask, buffer);
		instance.Permutation(buffer);
		Bytes.XorTo(BlockSize, next_mask, buffer);
		Bytes.XorTo(BlockSize, buffer, tag_buffer);
	}

	private void AbsorbCiphertext() {
		XorTo(BlockSize, previous_mask, next_mask, buffer);
		instance.Permutation(buffer);
		XorTo(BlockSize, previous_mask, next_mask, buffer);
		Bytes.XorTo(BlockSize, buffer, tag_buffer);
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		int mlen = dataOperator.Len - (forEncryption ? 0 : MAC_SIZE);
		ProcessFinalAAD();
		int nblocks_c = 1 + mlen / BlockSize;
		int nblocks_m = (mlen % BlockSize) != 0 ? nblocks_c : nblocks_c - 1;
		int nblocks_ad = 1 + (IV_SIZE + adlen) / BlockSize;
		int nb_it = JavaMath.Max(nblocks_c + 1, nblocks_ad - 1);
		ProcessBytes(m_buf, output, outOff, nb_it, nblocks_m, nblocks_c, mlen, nblocks_ad);
		Bytes.XorTo(BlockSize, expanded_key, tag_buffer);
		instance.Permutation(tag_buffer);
		Bytes.XorTo(BlockSize, expanded_key, tag_buffer);
		JavaSystem.Arraycopy(tag_buffer, 0, mac, 0, MAC_SIZE);
	}

	protected override void ProcessBufferAAD(byte[] input, int inOff) {
	}

	public override int GetUpdateOutputSize(int len) {
		switch (m_state.ord) {
		case AeadBaseEngine.State.UNINITIALIZED:
			throw new System.ArgumentException(algorithmName + " needs call init function before getUpdateOutputSize");
		case AeadBaseEngine.State.DEC_FINAL:
		case AeadBaseEngine.State.ENC_FINAL:
			return 0;
		case AeadBaseEngine.State.ENC_AAD:
		case AeadBaseEngine.State.ENC_DATA:
		case AeadBaseEngine.State.ENC_INIT:
			{
				int total = m_bufPos + len;
				return total - total % BlockSize;
			}
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.DEC_DATA:
		case AeadBaseEngine.State.DEC_INIT:
			{
				int total = JavaMath.Max(0, m_bufPos + len - MAC_SIZE);
				return total - total % BlockSize;
			}
		}
		return JavaMath.Max(0, len + m_bufPos - MAC_SIZE);
	}

	public override int GetOutputSize(int len) {
		switch (m_state.ord) {
		case AeadBaseEngine.State.UNINITIALIZED:
			throw new System.ArgumentException(algorithmName + " needs call init function before getUpdateOutputSize");
		case AeadBaseEngine.State.DEC_FINAL:
		case AeadBaseEngine.State.ENC_FINAL:
			return 0;
		case AeadBaseEngine.State.ENC_AAD:
		case AeadBaseEngine.State.ENC_DATA:
		case AeadBaseEngine.State.ENC_INIT:
			return len + m_bufPos + MAC_SIZE;
		}
		return JavaMath.Max(0, len + m_bufPos - MAC_SIZE);
	}

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal) {
		FinishAAD2(nextState);
	}

	protected override void ProcessFinalAAD() {
		if (adOff == -1) {
			ad = ((AeadBaseEngine.StreamAadOperator)aadOperator).Bytes;
			adOff = 0;
			adlen = aadOperator.Len;
			aadOperator.Reset();
		}
		switch (m_state.ord) {
		case AeadBaseEngine.State.ENC_INIT:
		case AeadBaseEngine.State.DEC_INIT:
			ProcessAADBytes(tag_buffer);
			break;
		}
	}

	protected override void Reset(bool clearMac) {
		base.Reset(clearMac);
		Arrays.Fill(tag_buffer, unchecked((byte)(0)));
		Arrays.Fill(previous_outputMessage, unchecked((byte)(0)));
		nb_its = 0;
		adOff = -1;
	}

	protected override void CheckAAD() {
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_DATA:
			throw new System.ArgumentException(algorithmName + " cannot process AAD when the length of the plaintext to be processed exceeds the a block size");
		case AeadBaseEngine.State.ENC_DATA:
			throw new System.ArgumentException(algorithmName + " cannot process AAD when the length of the ciphertext to be processed exceeds the a block size");
		case AeadBaseEngine.State.ENC_FINAL:
			throw new System.ArgumentException(algorithmName + " cannot be reused for encryption");
		default:
			break;
		}
	}

	protected override bool CheckData(bool isDofinal) {
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.DEC_DATA:
			return false;
		case AeadBaseEngine.State.ENC_INIT:
		case AeadBaseEngine.State.ENC_AAD:
		case AeadBaseEngine.State.ENC_DATA:
			return true;
		case AeadBaseEngine.State.ENC_FINAL:
			throw new System.InvalidOperationException(AlgorithmName + " cannot be reused for encryption");
		default:
			throw new System.InvalidOperationException(AlgorithmName + " needs to be initialized");
		}
	}

	private void ProcessAADBytes(byte[] output) {
		int len = 0;
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_INIT:
			JavaSystem.Arraycopy(expanded_key, 0, current_mask, 0, BlockSize);
			JavaSystem.Arraycopy(npub, 0, output, 0, IV_SIZE);
			len += IV_SIZE;
			m_state = AeadBaseEngine.State.DecAad;
			break;
		case AeadBaseEngine.State.ENC_INIT:
			JavaSystem.Arraycopy(expanded_key, 0, current_mask, 0, BlockSize);
			JavaSystem.Arraycopy(npub, 0, output, 0, IV_SIZE);
			len += IV_SIZE;
			m_state = AeadBaseEngine.State.EncAad;
			break;
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.ENC_AAD:
			// If adlen is divisible by BLOCK_SIZE, add an additional padding block
			if (adOff == adlen) {
				Arrays.Fill(output, 0, BlockSize, unchecked((byte)(0)));
				output[0] = 0x01;
				return;
			}
			break;
		}
		int r_outlen = BlockSize - len;
		int r_adlen = adlen - adOff;
		// Fill with associated data if available
		if (r_outlen <= r_adlen) {
			// enough AD
			JavaSystem.Arraycopy(ad, adOff, output, len, r_outlen);
			adOff += r_outlen;
		}
		else {
			// not enough AD, need to pad
			if (r_adlen > 0) {
				JavaSystem.Arraycopy(ad, adOff, output, len, r_adlen);
				adOff += r_adlen;
			}
			Arrays.Fill(output, len + r_adlen, len + r_outlen, unchecked((byte)(0)));
			output[len + r_adlen] = 0x01;
			switch (m_state.ord) {
			case AeadBaseEngine.State.DEC_AAD:
				m_state = AeadBaseEngine.State.DecData;
				break;
			case AeadBaseEngine.State.ENC_AAD:
				m_state = AeadBaseEngine.State.EncData;
				break;
			}
		}
	}

	private void ProcessBytes(byte[] m, byte[] output, int outOff, int nb_it, int nblocks_m, int nblocks_c, int mlen, int nblocks_ad) {
		int rv = 0;
		byte[] outputMessage = new byte[BlockSize];
		int i;
		for (i = nb_its; i < nb_it; ++i) {
			int r_size = (i == nblocks_m - 1) ? mlen - i * BlockSize : BlockSize;
			// Compute mask for the next message
			Lfsr_step();
			if (i < nblocks_m) {
				// Compute ciphertext block
				ComputeCipherBlock(m, rv, r_size, output, outOff);
				if (forEncryption) {
					JavaSystem.Arraycopy(buffer, 0, outputMessage, 0, r_size);
				}
				else {
					JavaSystem.Arraycopy(m, rv, outputMessage, 0, r_size);
				}
				outOff += r_size;
				rv += r_size;
			}
			if (i > 0 && i <= nblocks_c) {
				//get_c_block: Compute tag for ciphertext block
				int block_offset = (i - 1) * BlockSize;
				// If clen is divisible by BLOCK_SIZE, add an additional padding block
				if (block_offset == mlen) {
					Arrays.Fill(buffer, 1, BlockSize, unchecked((byte)(0)));
					buffer[0] = 0x01;
				}
				else {
					int r_clen = mlen - block_offset;
					// Fill with ciphertext if available
					if (BlockSize <= r_clen) {
						// enough ciphertext
						JavaSystem.Arraycopy(previous_outputMessage, 0, buffer, 0, BlockSize);
					}
					else {
						// not enough ciphertext, need to pad
						if (r_clen > 0) {
							JavaSystem.Arraycopy(previous_outputMessage, 0, buffer, 0, r_clen);
							Arrays.Fill(buffer, r_clen, BlockSize, unchecked((byte)(0)));
							buffer[r_clen] = 0x01;
						}
					}
				}
				AbsorbCiphertext();
			}
			// If there is any AD left, compute tag for AD block
			if (i + 1 < nblocks_ad) {
				AbsorbAAD();
			}
			// Cyclically shift the mask buffers
			// Value of next_mask will be computed in the next iteration
			SwapMasks();
			JavaSystem.Arraycopy(outputMessage, 0, previous_outputMessage, 0, BlockSize);
		}
		nb_its = i;
	}

	public static void XorTo(int len, byte[] x, byte[] y, byte[] z) {
		for (int i = 0; i < len; ++i) {
			z[i] = unchecked((byte)(z[i] ^ ((sbyte)x[i] ^ (sbyte)y[i])));
		}
	}
}
