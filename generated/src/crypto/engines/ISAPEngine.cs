namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// ISAP AEAD v2, https://isap.iaik.tugraz.at/
/// https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/isap-spec-final.pdf
/// </summary>
/// <remarks>
/// ISAP AEAD v2 with reference to C Reference Impl from: https://github.com/isap-lwc/isap-code-package
/// </remarks>
public partial class IsapEngine : AeadBaseEngine {
	public partial class IsapType : Org.BouncyCastle.Sharpen.Enum {
		public static readonly IsapType IsapA128a = (IsapType)new IsapType().Init("ISAP_A_128A", 0);

		public static readonly IsapType IsapK128a = (IsapType)new IsapType().Init("ISAP_K_128A", 1);

		public static readonly IsapType IsapA128 = (IsapType)new IsapType().Init("ISAP_A_128", 2);

		public static readonly IsapType IsapK128 = (IsapType)new IsapType().Init("ISAP_K_128", 3);

		private static readonly IsapType[] values_ = { IsapA128a, IsapK128a, IsapA128, IsapK128 };

		public static IsapType[] Values() {
			return (IsapType[])values_.Clone();
		}

		public static IsapType ValueOf(string name) {
			return (IsapType)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(IsapType), name);
		}
	}

	public IsapEngine(IsapEngine.IsapType isapType) {
		KEY_SIZE = IV_SIZE = MAC_SIZE = 16;
		switch (isapType.Ordinal()) {
		case 0 /* ISAP_A_128A */:
			ISAPAEAD = new IsapEngine.Isapaead_A_128A(this);
			algorithmName = "ISAP-A-128A AEAD";
			break;
		case 1 /* ISAP_K_128A */:
			ISAPAEAD = new IsapEngine.Isapaead_K_128A(this);
			algorithmName = "ISAP-K-128A AEAD";
			break;
		case 2 /* ISAP_A_128 */:
			ISAPAEAD = new IsapEngine.Isapaead_A_128(this);
			algorithmName = "ISAP-A-128 AEAD";
			break;
		case 3 /* ISAP_K_128 */:
			ISAPAEAD = new IsapEngine.Isapaead_K_128(this);
			algorithmName = "ISAP-K-128 AEAD";
			break;
		default:
			throw new System.ArgumentException("Incorrect ISAP parameter");
		}
		AADBufferSize = BlockSize;
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Immediate, AeadBaseEngine.AadOperatorType.Default, AeadBaseEngine.DataOperatorType.Counter);
	}

	private const int ISAP_STATE_SZ = 40;

	private byte[] k;

	private byte[] npub;

	private int ISAP_rH;

	private readonly IsapEngine.IIsap_Aead ISAPAEAD;

	internal partial interface IIsap_Aead {
		void Init();

		void Reset();

		void AbsorbMacBlock(byte[] input, int inOff);

		void AbsorbFinalAADBlock();

		void ProcessEncBlock(byte[] input, int inOff, byte[] output, int outOff);

		void ProcessEncFinalBlock(byte[] output, int outOff);

		void ProcessMACFinal(byte[] input, int inOff, int len, byte[] tag);
	}

	internal abstract partial class Isapaead_A : IsapEngine.IIsap_Aead {
		internal long[] k64;

		internal long[] npub64;

		// protected (not private): assigned by the ISAPAEAD_A subclasses below; a private
		// superclass field is not reachable by bare name from a subclass, so EffectivelyPrivate
		// is a false positive here.
		protected long ISAP_IV1_64;

		protected long ISAP_IV2_64;

		protected long ISAP_IV3_64;

		internal AsconPermutationFriend.AsconPermutation p;

		internal AsconPermutationFriend.AsconPermutation mac;

		internal Isapaead_A(IsapEngine outer_) {
			this.outer_ = outer_;
			outer_.ISAP_rH = 64;
			outer_.BlockSize = (outer_.ISAP_rH + 7) >> 3;
			p = new AsconPermutationFriend.AsconPermutation();
			mac = new AsconPermutationFriend.AsconPermutation();
		}

		public virtual void Init() {
			npub64 = new long[GetLongSize(outer_.npub.Length)];
			k64 = new long[GetLongSize(outer_.k.Length)];
			Pack.BigEndianToLong(outer_.npub, 0, npub64);
			Pack.BigEndianToLong(outer_.k, 0, k64);
		}

		internal abstract void PX1(AsconPermutationFriend.AsconPermutation p);

		internal abstract void PX2(AsconPermutationFriend.AsconPermutation p);

		public virtual void AbsorbMacBlock(byte[] input, int inOff) {
			mac.x0 ^= Pack.BigEndianToLong(input, inOff);
			mac.P(12);
		}

		public virtual void AbsorbFinalAADBlock() {
			for (int i = 0; i < outer_.m_aadPos; ++i) {
				mac.x0 ^= (outer_.m_aad[i] & 0xFFL) << ((7 - i) << 3);
			}
			mac.x0 ^= 0x80L << ((7 - outer_.m_aadPos) << 3);
			mac.P(12);
			mac.x4 ^= 1L;
		}

		public virtual void ProcessMACFinal(byte[] input, int inOff, int len, byte[] tag) {
			for (int i = 0; i < len; ++i) {
				mac.x0 ^= (input[inOff++] & 0xFFL) << ((7 - i) << 3);
			}
			mac.x0 ^= 0x80L << ((7 - len) << 3);
			mac.P(12);
			// Derive K*
			Pack.LongToBigEndian(mac.x0, tag, 0);
			Pack.LongToBigEndian(mac.x1, tag, 8);
			long tmp_x2 = mac.x2;
			long tmp_x3 = mac.x3;
			long tmp_x4 = mac.x4;
			Isap_rk(mac, ISAP_IV2_64, tag, outer_.KEY_SIZE);
			mac.x2 = tmp_x2;
			mac.x3 = tmp_x3;
			mac.x4 = tmp_x4;
			// Squeeze tag
			mac.P(12);
			Pack.LongToBigEndian(mac.x0, tag, 0);
			Pack.LongToBigEndian(mac.x1, tag, 8);
		}

		internal void Isap_rk(AsconPermutationFriend.AsconPermutation p, long iv64, byte[] y, int ylen) {
			// Init state
			p.Set(k64[0], k64[1], iv64, 0L, 0L);
			p.P(12);
			// Absorb Y
			for (int i = 0; i < (ylen << 3) - 1; i++) {
				p.x0 ^= (((((sbyte)y[i >>> 3] >>> (7 - (i & 7))) & 0x01) << 7) & 0xFFL) << 56;
				PX2(p);
			}
			p.x0 ^= (((y[ylen - 1]) & 0x01L) << 7) << 56;
			p.P(12);
		}

		public virtual void ProcessEncBlock(byte[] input, int inOff, byte[] output, int outOff) {
			Pack.LongToBigEndian(Pack.BigEndianToLong(input, inOff) ^ p.x0, output, outOff);
			PX1(p);
		}

		public virtual void ProcessEncFinalBlock(byte[] output, int outOff) {
			/* Encrypt final m block */
			byte[] xo = Pack.LongToBigEndian(p.x0);
			Bytes.Xor(outer_.m_bufPos, xo, outer_.m_buf, output, outOff);
		}

		public virtual void Reset() {
			// Init state
			Isap_rk(p, ISAP_IV3_64, outer_.npub, outer_.IV_SIZE);
			p.x3 = npub64[0];
			p.x4 = npub64[1];
			PX1(p);
			// Init State for mac
			mac.Set(npub64[0], npub64[1], ISAP_IV1_64, 0L, 0L);
			mac.P(12);
		}

		internal int GetLongSize(int x) {
			return ((x + 7) >>> 3);
		}

		internal readonly IsapEngine outer_;
	}

	internal partial class Isapaead_A_128A : IsapEngine.Isapaead_A {
		internal Isapaead_A_128A(IsapEngine outer_) : base(outer_) {
			this.outer_ = outer_;
			ISAP_IV1_64 = 108156764297430540L;
			ISAP_IV2_64 = 180214358335358476L;
			ISAP_IV3_64 = 252271952373286412L;
		}

		internal override void PX1(AsconPermutationFriend.AsconPermutation p) {
			p.P(6);
		}

		internal override void PX2(AsconPermutationFriend.AsconPermutation p) {
			p.Round(0x4bL);
		}

		internal readonly IsapEngine outer_;
	}

	internal partial class Isapaead_A_128 : IsapEngine.Isapaead_A {
		internal Isapaead_A_128(IsapEngine outer_) : base(outer_) {
			this.outer_ = outer_;
			ISAP_IV1_64 = 108156764298152972L;
			ISAP_IV2_64 = 180214358336080908L;
			ISAP_IV3_64 = 252271952374008844L;
		}

		internal override void PX1(AsconPermutationFriend.AsconPermutation p) {
			p.P(12);
		}

		internal override void PX2(AsconPermutationFriend.AsconPermutation p) {
			p.P(12);
		}

		internal readonly IsapEngine outer_;
	}

	internal abstract partial class Isapaead_K : IsapEngine.IIsap_Aead {
		internal int ISAP_STATE_SZ_CRYPTO_NPUBBYTES;

		// protected (not private): assigned by the ISAPAEAD_K subclasses below; a private
		// superclass field is not reachable by bare name from a subclass, so EffectivelyPrivate
		// is a false positive here.
		protected short[] ISAP_IV1_16;

		protected short[] ISAP_IV2_16;

		protected short[] ISAP_IV3_16;

		internal short[] k16;

		internal short[] iv16;

		internal readonly int[] KeccakF400RoundConstants = new int[] { 0x0001, 0x8082, 0x808a, 0x8000, 0x808b, 0x0001, 0x8081, 0x8009, 0x008a, 0x0088, 0x8009, 0x000a, 0x808b, 0x008b, 0x8089, 0x8003, 0x8002, 0x0080, 0x800a, 0x000a };

		// protected (not private): read by the ISAPAEAD_K subclasses below; a private superclass
		// field is not reachable by bare name from a subclass, so EffectivelyPrivate is a false
		// positive on SX, E and C.
		protected short[] SX = new short[25];

		internal short[] macSX = new short[25];

		protected short[] E = new short[25];

		protected short[] C = new short[5];

		internal short[] macE = new short[25];

		internal short[] macC = new short[5];

		internal Isapaead_K(IsapEngine outer_) {
			this.outer_ = outer_;
			Init_();
			outer_.ISAP_rH = 144;
			outer_.BlockSize = (outer_.ISAP_rH + 7) >> 3;
		}

		public virtual void Init() {
			k16 = new short[outer_.k.Length >> 1];
			Pack.LittleEndianToShort(outer_.k, 0, k16, 0, k16.Length);
			iv16 = new short[outer_.npub.Length >> 1];
			Pack.LittleEndianToShort(outer_.npub, 0, iv16, 0, iv16.Length);
		}

		public virtual void Reset() {
			// Init state
			Arrays.Fill(SX, (sbyte)(unchecked((byte)(0))));
			Isap_rk(ISAP_IV3_16, outer_.npub, outer_.IV_SIZE, SX, ISAP_STATE_SZ_CRYPTO_NPUBBYTES, C);
			JavaSystem.Arraycopy(iv16, 0, SX, 17, 8);
			PermuteRoundsKX(SX, E, C);
			// Init state for mac
			Arrays.Fill(macSX, 12, 25, unchecked((short)(0)));
			JavaSystem.Arraycopy(iv16, 0, macSX, 0, 8);
			JavaSystem.Arraycopy(ISAP_IV1_16, 0, macSX, 8, 4);
			PermuteRoundsHX(macSX, macE, macC);
		}

		internal abstract void PermuteRoundsHX(short[] SX, short[] E, short[] C);

		internal abstract void PermuteRoundsKX(short[] SX, short[] E, short[] C);

		internal abstract void PermuteRoundsBX(short[] SX, short[] E, short[] C);

		public virtual void AbsorbMacBlock(byte[] input, int inOff) {
			ByteToShortXor(input, inOff, macSX, outer_.BlockSize >> 1);
			PermuteRoundsHX(macSX, macE, macC);
		}

		public virtual void AbsorbFinalAADBlock() {
			for (int i = 0; i < outer_.m_aadPos; i++) {
				macSX[i >> 1] = unchecked((short)(macSX[i >> 1] ^ ((outer_.m_aad[i] & 0xFF) << ((i & 1) << 3))));
			}
			macSX[outer_.m_aadPos >> 1] = unchecked((short)(macSX[outer_.m_aadPos >> 1] ^ (0x80 << ((outer_.m_aadPos & 1) << 3))));
			PermuteRoundsHX(macSX, macE, macC);
			// Domain seperation
			macSX[24] = unchecked((short)(macSX[24] ^ (0x0100)));
		}

		internal virtual void Isap_rk(short[] iv16, byte[] y, int ylen, short[] out16, int outlen, short[] C) {
			// Init state
			short[] SX = new short[25];
			short[] E = new short[25];
			JavaSystem.Arraycopy(k16, 0, SX, 0, 8);
			JavaSystem.Arraycopy(iv16, 0, SX, 8, 4);
			PermuteRoundsKX(SX, E, C);
			// Absorb all bits of Y
			for (int i = 0; i < (ylen << 3) - 1; i++) {
				SX[0] = unchecked((short)(SX[0] ^ (((((sbyte)y[i >> 3] >>> (7 - (i & 7))) & 0x01) << 7))));
				PermuteRoundsBX(SX, E, C);
			}
			SX[0] = unchecked((short)(SX[0] ^ ((((y[ylen - 1]) & 0x01) << 7))));
			PermuteRoundsKX(SX, E, C);
			// Extract K*
			JavaSystem.Arraycopy(SX, 0, out16, 0, outlen == ISAP_STATE_SZ_CRYPTO_NPUBBYTES ? 17 : 8);
		}

		public virtual void ProcessMACFinal(byte[] input, int inOff, int len, byte[] tag) {
			// Absorb C final block
			for (int i = 0; i < len; i++) {
				macSX[i >> 1] = unchecked((short)(macSX[i >> 1] ^ ((input[inOff++] & 0xFF) << ((i & 1) << 3))));
			}
			macSX[len >> 1] = unchecked((short)(macSX[len >> 1] ^ (0x80 << ((len & 1) << 3))));
			PermuteRoundsHX(macSX, macE, macC);
			// Derive K*
			Pack.ShortToLittleEndian(macSX, 0, 8, tag, 0);
			Isap_rk(ISAP_IV2_16, tag, outer_.KEY_SIZE, macSX, outer_.KEY_SIZE, macC);
			// Squeeze tag
			PermuteRoundsHX(macSX, macE, macC);
			Pack.ShortToLittleEndian(macSX, 0, 8, tag, 0);
		}

		public virtual void ProcessEncBlock(byte[] input, int inOff, byte[] output, int outOff) {
			for (int i = 0; i < outer_.BlockSize; ++i) {
				output[outOff++] = (byte)((SX[i >> 1] >>> ((i & 1) << 3)) ^ (sbyte)input[inOff++]);
			}
			PermuteRoundsKX(SX, E, C);
		}

		public virtual void ProcessEncFinalBlock(byte[] output, int outOff) {
			// Squeeze full or partial lane and stop
			for (int i = 0; i < outer_.m_bufPos; ++i) {
				output[outOff++] = (byte)((SX[i >> 1] >>> ((i & 1) << 3)) ^ (sbyte)outer_.m_buf[i]);
			}
		}

		internal void ByteToShortXor(byte[] input, int inOff, short[] output, int outLen) {
			for (int i = 0; i < outLen; ++i) {
				output[i] ^= Pack.LittleEndianToShort(input, inOff + (i << 1));
			}
		}

		internal virtual void Rounds12X(short[] SX, short[] E, short[] C) {
			PrepareThetaX(SX, C);
			Rounds_8_18(SX, E, C);
		}

		internal virtual void Rounds_4_18(short[] SX, short[] E, short[] C) {
			ThetaRhoPiChiIotaPrepareTheta(4, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(5, E, SX, C);
			ThetaRhoPiChiIotaPrepareTheta(6, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(7, E, SX, C);
			Rounds_8_18(SX, E, C);
		}

		internal virtual void Rounds_8_18(short[] SX, short[] E, short[] C) {
			ThetaRhoPiChiIotaPrepareTheta(8, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(9, E, SX, C);
			ThetaRhoPiChiIotaPrepareTheta(10, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(11, E, SX, C);
			Rounds_12_18(SX, E, C);
		}

		internal virtual void Rounds_12_18(short[] SX, short[] E, short[] C) {
			ThetaRhoPiChiIotaPrepareTheta(12, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(13, E, SX, C);
			ThetaRhoPiChiIotaPrepareTheta(14, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(15, E, SX, C);
			ThetaRhoPiChiIotaPrepareTheta(16, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(17, E, SX, C);
			ThetaRhoPiChiIotaPrepareTheta(18, SX, E, C);
			ThetaRhoPiChiIota(E, SX, C);
		}

		internal virtual void PrepareThetaX(short[] SX, short[] C) {
			C[0] = (short)(SX[0] ^ SX[5] ^ SX[10] ^ SX[15] ^ SX[20]);
			C[1] = (short)(SX[1] ^ SX[6] ^ SX[11] ^ SX[16] ^ SX[21]);
			C[2] = (short)(SX[2] ^ SX[7] ^ SX[12] ^ SX[17] ^ SX[22]);
			C[3] = (short)(SX[3] ^ SX[8] ^ SX[13] ^ SX[18] ^ SX[23]);
			C[4] = (short)(SX[4] ^ SX[9] ^ SX[14] ^ SX[19] ^ SX[24]);
		}

		internal short ROL16(short a, int offset) {
			return (short)(((a & 0xFFFF) << offset) ^ ((a & 0xFFFF) >>> (16 - offset)));
		}

		internal virtual void ThetaRhoPiChiIotaPrepareTheta(int i, short[] A, short[] E, short[] C) {
			short Da = (short)(C[4] ^ ROL16(C[1], 1));
			short De = (short)(C[0] ^ ROL16(C[2], 1));
			short Di = (short)(C[1] ^ ROL16(C[3], 1));
			short Do = (short)(C[2] ^ ROL16(C[4], 1));
			short Du = (short)(C[3] ^ ROL16(C[0], 1));
			short Ba = A[0] ^= Da;
			A[6] ^= De;
			short Be = ROL16(A[6], 12);
			A[12] ^= Di;
			short Bi = ROL16(A[12], 11);
			A[18] ^= Do;
			short Bo = ROL16(A[18], 5);
			A[24] ^= Du;
			short Bu = ROL16(A[24], 14);
			C[0] = E[0] = (short)(Ba ^ ((~Be) & Bi) ^ KeccakF400RoundConstants[i]);
			C[1] = E[1] = (short)(Be ^ ((~Bi) & Bo));
			C[2] = E[2] = (short)(Bi ^ ((~Bo) & Bu));
			C[3] = E[3] = (short)(Bo ^ ((~Bu) & Ba));
			C[4] = E[4] = (short)(Bu ^ ((~Ba) & Be));
			A[3] ^= Do;
			Ba = ROL16(A[3], 12);
			A[9] ^= Du;
			Be = ROL16(A[9], 4);
			A[10] ^= Da;
			Bi = ROL16(A[10], 3);
			A[16] ^= De;
			Bo = ROL16(A[16], 13);
			A[22] ^= Di;
			Bu = ROL16(A[22], 13);
			E[5] = (short)(Ba ^ ((~Be) & Bi));
			C[0] ^= E[5];
			E[6] = (short)(Be ^ ((~Bi) & Bo));
			C[1] ^= E[6];
			E[7] = (short)(Bi ^ ((~Bo) & Bu));
			C[2] ^= E[7];
			E[8] = (short)(Bo ^ ((~Bu) & Ba));
			C[3] ^= E[8];
			E[9] = (short)(Bu ^ ((~Ba) & Be));
			C[4] ^= E[9];
			A[1] ^= De;
			Ba = ROL16(A[1], 1);
			A[7] ^= Di;
			Be = ROL16(A[7], 6);
			A[13] ^= Do;
			Bi = ROL16(A[13], 9);
			A[19] ^= Du;
			Bo = ROL16(A[19], 8);
			A[20] ^= Da;
			Bu = ROL16(A[20], 2);
			E[10] = (short)(Ba ^ ((~Be) & Bi));
			C[0] ^= E[10];
			E[11] = (short)(Be ^ ((~Bi) & Bo));
			C[1] ^= E[11];
			E[12] = (short)(Bi ^ ((~Bo) & Bu));
			C[2] ^= E[12];
			E[13] = (short)(Bo ^ ((~Bu) & Ba));
			C[3] ^= E[13];
			E[14] = (short)(Bu ^ ((~Ba) & Be));
			C[4] ^= E[14];
			A[4] ^= Du;
			Ba = ROL16(A[4], 11);
			A[5] ^= Da;
			Be = ROL16(A[5], 4);
			A[11] ^= De;
			Bi = ROL16(A[11], 10);
			A[17] ^= Di;
			Bo = ROL16(A[17], 15);
			A[23] ^= Do;
			Bu = ROL16(A[23], 8);
			E[15] = (short)(Ba ^ ((~Be) & Bi));
			C[0] ^= E[15];
			E[16] = (short)(Be ^ ((~Bi) & Bo));
			C[1] ^= E[16];
			E[17] = (short)(Bi ^ ((~Bo) & Bu));
			C[2] ^= E[17];
			E[18] = (short)(Bo ^ ((~Bu) & Ba));
			C[3] ^= E[18];
			E[19] = (short)(Bu ^ ((~Ba) & Be));
			C[4] ^= E[19];
			A[2] ^= Di;
			Ba = ROL16(A[2], 14);
			A[8] ^= Do;
			Be = ROL16(A[8], 7);
			A[14] ^= Du;
			Bi = ROL16(A[14], 7);
			A[15] ^= Da;
			Bo = ROL16(A[15], 9);
			A[21] ^= De;
			Bu = ROL16(A[21], 2);
			E[20] = (short)(Ba ^ ((~Be) & Bi));
			C[0] ^= E[20];
			E[21] = (short)(Be ^ ((~Bi) & Bo));
			C[1] ^= E[21];
			E[22] = (short)(Bi ^ ((~Bo) & Bu));
			C[2] ^= E[22];
			E[23] = (short)(Bo ^ ((~Bu) & Ba));
			C[3] ^= E[23];
			E[24] = (short)(Bu ^ ((~Ba) & Be));
			C[4] ^= E[24];
		}

		internal virtual void ThetaRhoPiChiIota(short[] A, short[] E, short[] C) {
			short Da = (short)(C[4] ^ ROL16(C[1], 1));
			short De = (short)(C[0] ^ ROL16(C[2], 1));
			short Di = (short)(C[1] ^ ROL16(C[3], 1));
			short Do = (short)(C[2] ^ ROL16(C[4], 1));
			short Du = (short)(C[3] ^ ROL16(C[0], 1));
			short Ba = A[0] ^= Da;
			A[6] ^= De;
			short Be = ROL16(A[6], 12);
			A[12] ^= Di;
			short Bi = ROL16(A[12], 11);
			A[18] ^= Do;
			short Bo = ROL16(A[18], 5);
			A[24] ^= Du;
			short Bu = ROL16(A[24], 14);
			E[0] = (short)(Ba ^ ((~Be) & Bi) ^ KeccakF400RoundConstants[19]);
			E[1] = (short)(Be ^ ((~Bi) & Bo));
			E[2] = (short)(Bi ^ ((~Bo) & Bu));
			E[3] = (short)(Bo ^ ((~Bu) & Ba));
			E[4] = (short)(Bu ^ ((~Ba) & Be));
			A[3] ^= Do;
			Ba = ROL16(A[3], 12);
			A[9] ^= Du;
			Be = ROL16(A[9], 4);
			A[10] ^= Da;
			Bi = ROL16(A[10], 3);
			A[16] ^= De;
			Bo = ROL16(A[16], 13);
			A[22] ^= Di;
			Bu = ROL16(A[22], 13);
			E[5] = (short)(Ba ^ ((~Be) & Bi));
			E[6] = (short)(Be ^ ((~Bi) & Bo));
			E[7] = (short)(Bi ^ ((~Bo) & Bu));
			E[8] = (short)(Bo ^ ((~Bu) & Ba));
			E[9] = (short)(Bu ^ ((~Ba) & Be));
			A[1] ^= De;
			Ba = ROL16(A[1], 1);
			A[7] ^= Di;
			Be = ROL16(A[7], 6);
			A[13] ^= Do;
			Bi = ROL16(A[13], 9);
			A[19] ^= Du;
			Bo = ROL16(A[19], 8);
			A[20] ^= Da;
			Bu = ROL16(A[20], 2);
			E[10] = (short)(Ba ^ ((~Be) & Bi));
			E[11] = (short)(Be ^ ((~Bi) & Bo));
			E[12] = (short)(Bi ^ ((~Bo) & Bu));
			E[13] = (short)(Bo ^ ((~Bu) & Ba));
			E[14] = (short)(Bu ^ ((~Ba) & Be));
			A[4] ^= Du;
			Ba = ROL16(A[4], 11);
			A[5] ^= Da;
			Be = ROL16(A[5], 4);
			A[11] ^= De;
			Bi = ROL16(A[11], 10);
			A[17] ^= Di;
			Bo = ROL16(A[17], 15);
			A[23] ^= Do;
			Bu = ROL16(A[23], 8);
			E[15] = (short)(Ba ^ ((~Be) & Bi));
			E[16] = (short)(Be ^ ((~Bi) & Bo));
			E[17] = (short)(Bi ^ ((~Bo) & Bu));
			E[18] = (short)(Bo ^ ((~Bu) & Ba));
			E[19] = (short)(Bu ^ ((~Ba) & Be));
			A[2] ^= Di;
			Ba = ROL16(A[2], 14);
			A[8] ^= Do;
			Be = ROL16(A[8], 7);
			A[14] ^= Du;
			Bi = ROL16(A[14], 7);
			A[15] ^= Da;
			Bo = ROL16(A[15], 9);
			A[21] ^= De;
			Bu = ROL16(A[21], 2);
			E[20] = (short)(Ba ^ ((~Be) & Bi));
			E[21] = (short)(Be ^ ((~Bi) & Bo));
			E[22] = (short)(Bi ^ ((~Bo) & Bu));
			E[23] = (short)(Bo ^ ((~Bu) & Ba));
			E[24] = (short)(Bu ^ ((~Ba) & Be));
		}

		private void Init_() {
			ISAP_STATE_SZ_CRYPTO_NPUBBYTES = ISAP_STATE_SZ - outer_.IV_SIZE;
		}

		internal readonly IsapEngine outer_;
	}

	internal partial class Isapaead_K_128A : IsapEngine.Isapaead_K {
		internal Isapaead_K_128A(IsapEngine outer_) : base(outer_) {
			this.outer_ = outer_;
			ISAP_IV1_16 = new short[] { unchecked((short)(-32767)), 400, 272, 2056 };
			ISAP_IV2_16 = new short[] { unchecked((short)(-32766)), 400, 272, 2056 };
			ISAP_IV3_16 = new short[] { unchecked((short)(-32765)), 400, 272, 2056 };
		}

		internal override void PermuteRoundsHX(short[] SX, short[] E, short[] C) {
			PrepareThetaX(SX, C);
			Rounds_4_18(SX, E, C);
		}

		internal override void PermuteRoundsKX(short[] SX, short[] E, short[] C) {
			PrepareThetaX(SX, C);
			Rounds_12_18(SX, E, C);
		}

		internal override void PermuteRoundsBX(short[] SX, short[] E, short[] C) {
			PrepareThetaX(SX, C);
			ThetaRhoPiChiIotaPrepareTheta(19, SX, E, C);
			JavaSystem.Arraycopy(E, 0, SX, 0, E.Length);
		}

		internal readonly IsapEngine outer_;
	}

	internal partial class Isapaead_K_128 : IsapEngine.Isapaead_K {
		internal Isapaead_K_128(IsapEngine outer_) : base(outer_) {
			this.outer_ = outer_;
			ISAP_IV1_16 = new short[] { unchecked((short)(-32767)), 400, 3092, 3084 };
			ISAP_IV2_16 = new short[] { unchecked((short)(-32766)), 400, 3092, 3084 };
			ISAP_IV3_16 = new short[] { unchecked((short)(-32765)), 400, 3092, 3084 };
		}

		internal override void PermuteRoundsHX(short[] SX, short[] E, short[] C) {
			PrepareThetaX(SX, C);
			ThetaRhoPiChiIotaPrepareTheta(0, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(1, E, SX, C);
			ThetaRhoPiChiIotaPrepareTheta(2, SX, E, C);
			ThetaRhoPiChiIotaPrepareTheta(3, E, SX, C);
			Rounds_4_18(SX, E, C);
		}

		internal override void PermuteRoundsKX(short[] SX, short[] E, short[] C) {
			Rounds12X(SX, E, C);
		}

		internal override void PermuteRoundsBX(short[] SX, short[] E, short[] C) {
			Rounds12X(SX, E, C);
		}

		internal readonly IsapEngine outer_;
	}

	protected override void Init(byte[] key, byte[] iv) {
		npub = iv;
		k = key;
		ISAPAEAD.Init();
	}

	protected override void ProcessBufferAAD(byte[] input, int inOff) {
		ISAPAEAD.AbsorbMacBlock(input, inOff);
	}

	protected override void ProcessFinalAAD() {
		ISAPAEAD.AbsorbFinalAADBlock();
	}

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal) {
		FinishAAD3(nextState, isDoFinal);
	}

	protected override void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
		ISAPAEAD.ProcessEncBlock(input, inOff, output, outOff);
		ISAPAEAD.AbsorbMacBlock(output, outOff);
	}

	protected override void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
		ISAPAEAD.ProcessEncBlock(input, inOff, output, outOff);
		ISAPAEAD.AbsorbMacBlock(input, inOff);
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		ISAPAEAD.ProcessEncFinalBlock(output, outOff);
		if (forEncryption) {
			ISAPAEAD.ProcessMACFinal(output, outOff, m_bufPos, mac);
		}
		else {
			ISAPAEAD.ProcessMACFinal(m_buf, 0, m_bufPos, mac);
		}
	}

	protected override void Reset(bool clearMac) {
		base.Reset(clearMac);
		ISAPAEAD.Reset();
	}
}
