namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using HMac = Org.BouncyCastle.Crypto.Macs.HMac;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using IXof = Org.BouncyCastle.Crypto.IXof;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Mgf1BytesGenerator = Org.BouncyCastle.Crypto.Generators.Mgf1BytesGenerator;
using MgfParameters = Org.BouncyCastle.Crypto.Parameters.MgfParameters;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal abstract partial class SphincsPlusEngine {
	/// <remarks>Deprecated. obsolete to be removed</remarks>
	internal readonly bool robust;

	internal readonly int N;

	internal readonly int WOTS_W;

	internal readonly int WOTS_LOGW;

	internal readonly int WOTS_LEN;

	internal readonly int WOTS_LEN1;

	internal readonly int WOTS_LEN2;

	internal readonly int D;

	internal readonly int A;

	// FORS_HEIGHT
	internal readonly int K;

	// FORS_TREES
	internal readonly int H;

	// FULL_HEIGHT
	internal readonly int H_PRIME;

	// H / D
	internal readonly int T;

	// T = 1 << A
	public SphincsPlusEngine(bool robust, int n, uint w, uint d, int a, int k, uint h) {
		int w_ = unchecked((int)(w));
		int d_ = unchecked((int)(d));
		int h_ = unchecked((int)(h));
		this.N = n;
		/* SPX_WOTS_LEN2 is floor(log(len_1 * (w - 1)) / log(w)) + 1; we precompute */
		if (w_ == 16) {
			WOTS_LOGW = 4;
			WOTS_LEN1 = (8 * N / WOTS_LOGW);
			if (N <= 8) {
				WOTS_LEN2 = 2;
			}
			else if (N <= 136) {
				WOTS_LEN2 = 3;
			}
			else if (N <= 256) {
				WOTS_LEN2 = 4;
			}
			else {
				throw new System.ArgumentException("cannot precompute SPX_WOTS_LEN2 for n outside {2, .., 256}");
			}
		}
		else if (w_ == 256) {
			WOTS_LOGW = 8;
			WOTS_LEN1 = (8 * N / WOTS_LOGW);
			if (N <= 1) {
				WOTS_LEN2 = 1;
			}
			else if (N <= 256) {
				WOTS_LEN2 = 2;
			}
			else {
				throw new System.ArgumentException("cannot precompute SPX_WOTS_LEN2 for n outside {2, .., 256}");
			}
		}
		else {
			throw new System.ArgumentException("wots_w assumed 16 or 256");
		}
		this.WOTS_W = w_;
		this.WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
		this.robust = robust;
		this.D = d_;
		this.A = a;
		this.K = k;
		this.H = h_;
		this.H_PRIME = h_ / d_;
		this.T = 1 << a;
	}

	internal abstract void Init(byte[] pkSeed);

	public abstract byte[] F(byte[] pkSeed, Adrs adrs, byte[] m1);

	public abstract byte[] DoH(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2);

	internal abstract IndexedDigest H_msg(byte[] prf, byte[] pkSeed, byte[] pkRoot, byte[] message);

	public abstract byte[] T_l(byte[] pkSeed, Adrs adrs, byte[] m);

	internal abstract byte[] PRF(byte[] pkSeed, byte[] skSeed, Adrs adrs);

	public abstract byte[] PRF_msg(byte[] prf, byte[] randomiser, byte[] message);

	internal partial class Sha2Engine : SphincsPlusEngine {
		internal readonly HMac treeHMac;

		internal readonly Mgf1BytesGenerator mgf1;

		internal readonly byte[] hmacBuf;

		internal readonly IDigest msgDigest;

		internal readonly byte[] msgDigestBuf;

		internal readonly int bl;

		internal readonly IDigest sha256 = new Sha256Digest();

		internal byte[] sha256Buf;

		internal IMemoable msgMemo;

		internal IMemoable sha256Memo;

		public Sha2Engine(bool robust, int n, uint w, uint d, int a, int k, uint h) : base(robust, n, unchecked((uint)(unchecked((int)(w)))), unchecked((uint)(unchecked((int)(d)))), a, k, unchecked((uint)(unchecked((int)(h))))) {
			Init_();
			int w_ = unchecked((int)(w));
			int d_ = unchecked((int)(d));
			int h_ = unchecked((int)(h));
			if (n == 16) {
				this.msgDigest = new Sha256Digest();
				this.treeHMac = new HMac(new Sha256Digest());
				this.mgf1 = new Mgf1BytesGenerator(new Sha256Digest());
				this.bl = 64;
			}
			else {
				this.msgDigest = new Sha512Digest();
				this.treeHMac = new HMac(new Sha512Digest());
				this.mgf1 = new Mgf1BytesGenerator(new Sha512Digest());
				this.bl = 128;
			}
			this.hmacBuf = new byte[treeHMac.GetMacSize()];
			this.msgDigestBuf = new byte[msgDigest.GetDigestSize()];
		}

		internal override void Init(byte[] pkSeed) {
			byte[] padding = new byte[bl];
			msgDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			msgDigest.BlockUpdate(padding, 0, bl - N);
			// toByte(0, 64 - n)
			msgMemo = ((IMemoable)msgDigest).Copy();
			msgDigest.Reset();
			sha256.BlockUpdate(pkSeed, 0, pkSeed.Length);
			sha256.BlockUpdate(padding, 0, 64 - pkSeed.Length);
			// toByte(0, 64 - n)
			sha256Memo = ((IMemoable)sha256).Copy();
			sha256.Reset();
		}

		public override byte[] F(byte[] pkSeed, Adrs adrs, byte[] m1) {
			byte[] compressedADRS = CompressedAdrs(adrs);
			if (robust) {
				m1 = Bitmask256(Arrays.Concatenate(pkSeed, compressedADRS), m1);
			}
			((IMemoable)sha256).Reset(sha256Memo);
			sha256.BlockUpdate(compressedADRS, 0, compressedADRS.Length);
			sha256.BlockUpdate(m1, 0, m1.Length);
			sha256.DoFinal(sha256Buf, 0);
			return Arrays.CopyOfRange(sha256Buf, 0, N);
		}

		public override byte[] DoH(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2) {
			byte[] compressedADRS = CompressedAdrs(adrs);
			((IMemoable)msgDigest).Reset(msgMemo);
			msgDigest.BlockUpdate(compressedADRS, 0, compressedADRS.Length);
			if (robust) {
				byte[] m1m2 = Bitmask(Arrays.Concatenate(pkSeed, compressedADRS), m1, m2);
				msgDigest.BlockUpdate(m1m2, 0, m1m2.Length);
			}
			else {
				msgDigest.BlockUpdate(m1, 0, m1.Length);
				msgDigest.BlockUpdate(m2, 0, m2.Length);
			}
			msgDigest.DoFinal(msgDigestBuf, 0);
			return Arrays.CopyOfRange(msgDigestBuf, 0, N);
		}

		internal override IndexedDigest H_msg(byte[] prf, byte[] pkSeed, byte[] pkRoot, byte[] message) {
			int forsMsgBytes = ((A * K) + 7) / 8;
			int leafBits = H / D;
			int treeBits = H - leafBits;
			int leafBytes = (leafBits + 7) / 8;
			int treeBytes = (treeBits + 7) / 8;
			int m = forsMsgBytes + leafBytes + treeBytes;
			byte[] @out = new byte[m];
			byte[] dig = new byte[msgDigest.GetDigestSize()];
			msgDigest.BlockUpdate(prf, 0, prf.Length);
			msgDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			msgDigest.BlockUpdate(pkRoot, 0, pkRoot.Length);
			msgDigest.BlockUpdate(message, 0, message.Length);
			msgDigest.DoFinal(dig, 0);
			@out = Bitmask(Arrays.Concatenate(prf, pkSeed, dig), @out);
			// tree index
			// currently, only indexes up to 64 bits are supported
			byte[] treeIndexBuf = new byte[8];
			JavaSystem.Arraycopy(@out, forsMsgBytes, treeIndexBuf, 8 - treeBytes, treeBytes);
			long treeIndex = Pack.BigEndianToLong(treeIndexBuf, 0);
			treeIndex &= (~0L) >>> (64 - treeBits);
			byte[] leafIndexBuf = new byte[4];
			JavaSystem.Arraycopy(@out, forsMsgBytes + treeBytes, leafIndexBuf, 4 - leafBytes, leafBytes);
			int leafIndex = Pack.BigEndianToInt(leafIndexBuf, 0);
			leafIndex &= (~0) >>> (32 - leafBits);
			return new IndexedDigest(unchecked((ulong)(treeIndex)), unchecked((uint)(leafIndex)), Arrays.CopyOfRange(@out, 0, forsMsgBytes));
		}

		public override byte[] T_l(byte[] pkSeed, Adrs adrs, byte[] m) {
			byte[] compressedADRS = CompressedAdrs(adrs);
			if (robust) {
				m = Bitmask(Arrays.Concatenate(pkSeed, compressedADRS), m);
			}
			((IMemoable)msgDigest).Reset(msgMemo);
			msgDigest.BlockUpdate(compressedADRS, 0, compressedADRS.Length);
			msgDigest.BlockUpdate(m, 0, m.Length);
			msgDigest.DoFinal(msgDigestBuf, 0);
			return Arrays.CopyOfRange(msgDigestBuf, 0, N);
		}

		internal override byte[] PRF(byte[] pkSeed, byte[] skSeed, Adrs adrs) {
			int n = skSeed.Length;
			((IMemoable)sha256).Reset(sha256Memo);
			byte[] compressedADRS = CompressedAdrs(adrs);
			sha256.BlockUpdate(compressedADRS, 0, compressedADRS.Length);
			sha256.BlockUpdate(skSeed, 0, skSeed.Length);
			sha256.DoFinal(sha256Buf, 0);
			return Arrays.CopyOfRange(sha256Buf, 0, n);
		}

		public override byte[] PRF_msg(byte[] prf, byte[] randomiser, byte[] message) {
			treeHMac.Init(new KeyParameter(prf));
			treeHMac.BlockUpdate(randomiser, 0, randomiser.Length);
			treeHMac.BlockUpdate(message, 0, message.Length);
			treeHMac.DoFinal(hmacBuf, 0);
			return Arrays.CopyOfRange(hmacBuf, 0, N);
		}

		internal byte[] CompressedAdrs(Adrs adrs) {
			byte[] rv = new byte[22];
			JavaSystem.Arraycopy(adrs.value, Adrs.OFFSET_LAYER + 3, rv, 0, 1);
			// LSB layer address
			JavaSystem.Arraycopy(adrs.value, Adrs.OFFSET_TREE + 4, rv, 1, 8);
			// LS 8 bytes Tree address
			JavaSystem.Arraycopy(adrs.value, Adrs.OFFSET_TYPE + 3, rv, 9, 1);
			// LSB type
			JavaSystem.Arraycopy(adrs.value, 20, rv, 10, 12);
			return rv;
		}

		protected virtual byte[] Bitmask(byte[] key, byte[] m) {
			byte[] mask = new byte[m.Length];
			mgf1.Init(new MgfParameters(key));
			mgf1.GenerateBytes(mask, 0, mask.Length);
			Bytes.XorTo(m.Length, m, mask);
			return mask;
		}

		protected virtual byte[] Bitmask(byte[] key, byte[] m1, byte[] m2) {
			byte[] mask = new byte[m1.Length + m2.Length];
			mgf1.Init(new MgfParameters(key));
			mgf1.GenerateBytes(mask, 0, mask.Length);
			Bytes.XorTo(m1.Length, m1, mask);
			Bytes.XorTo(m2.Length, m2, 0, mask, m1.Length);
			return mask;
		}

		protected virtual byte[] Bitmask256(byte[] key, byte[] m) {
			byte[] mask = new byte[m.Length];
			Mgf1BytesGenerator mgf1 = new Mgf1BytesGenerator(new Sha256Digest());
			mgf1.Init(new MgfParameters(key));
			mgf1.GenerateBytes(mask, 0, mask.Length);
			Bytes.XorTo(m.Length, m, mask);
			return mask;
		}

		private void Init_() {
			sha256Buf = new byte[sha256.GetDigestSize()];
		}
	}

	internal partial class Shake256Engine : SphincsPlusEngine {
		internal readonly IXof treeDigest;

		internal readonly IXof maskDigest;

		public Shake256Engine(bool robust, int n, uint w, uint d, int a, int k, uint h) : base(robust, n, unchecked((uint)(unchecked((int)(w)))), unchecked((uint)(unchecked((int)(d)))), a, k, unchecked((uint)(unchecked((int)(h))))) {
			int w_ = unchecked((int)(w));
			int d_ = unchecked((int)(d));
			int h_ = unchecked((int)(h));
			this.treeDigest = new ShakeDigest(256);
			this.maskDigest = new ShakeDigest(256);
		}

		internal override void Init(byte[] pkSeed) {
		}

		public override byte[] F(byte[] pkSeed, Adrs adrs, byte[] m1) {
			byte[] mTheta = m1;
			if (robust) {
				mTheta = Bitmask(pkSeed, adrs, m1);
			}
			byte[] rv = new byte[N];
			treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			treeDigest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			treeDigest.BlockUpdate(mTheta, 0, mTheta.Length);
			treeDigest.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		public override byte[] DoH(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2) {
			byte[] rv = new byte[N];
			treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			treeDigest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			if (robust) {
				byte[] m1m2 = Bitmask(pkSeed, adrs, m1, m2);
				treeDigest.BlockUpdate(m1m2, 0, m1m2.Length);
			}
			else {
				treeDigest.BlockUpdate(m1, 0, m1.Length);
				treeDigest.BlockUpdate(m2, 0, m2.Length);
			}
			treeDigest.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		internal override IndexedDigest H_msg(byte[] R, byte[] pkSeed, byte[] pkRoot, byte[] message) {
			int forsMsgBytes = ((A * K) + 7) / 8;
			int leafBits = H / D;
			int treeBits = H - leafBits;
			int leafBytes = (leafBits + 7) / 8;
			int treeBytes = (treeBits + 7) / 8;
			int m = forsMsgBytes + leafBytes + treeBytes;
			byte[] @out = new byte[m];
			treeDigest.BlockUpdate(R, 0, R.Length);
			treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			treeDigest.BlockUpdate(pkRoot, 0, pkRoot.Length);
			treeDigest.BlockUpdate(message, 0, message.Length);
			treeDigest.OutputFinal(@out, 0, @out.Length);
			// tree index
			// currently, only indexes up to 64 bits are supported
			byte[] treeIndexBuf = new byte[8];
			JavaSystem.Arraycopy(@out, forsMsgBytes, treeIndexBuf, 8 - treeBytes, treeBytes);
			long treeIndex = Pack.BigEndianToLong(treeIndexBuf, 0);
			treeIndex &= (~0L) >>> (64 - treeBits);
			byte[] leafIndexBuf = new byte[4];
			JavaSystem.Arraycopy(@out, forsMsgBytes + treeBytes, leafIndexBuf, 4 - leafBytes, leafBytes);
			int leafIndex = Pack.BigEndianToInt(leafIndexBuf, 0);
			leafIndex &= (~0) >>> (32 - leafBits);
			return new IndexedDigest(unchecked((ulong)(treeIndex)), unchecked((uint)(leafIndex)), Arrays.CopyOfRange(@out, 0, forsMsgBytes));
		}

		public override byte[] T_l(byte[] pkSeed, Adrs adrs, byte[] m) {
			byte[] mTheta = m;
			if (robust) {
				mTheta = Bitmask(pkSeed, adrs, m);
			}
			byte[] rv = new byte[N];
			treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			treeDigest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			treeDigest.BlockUpdate(mTheta, 0, mTheta.Length);
			treeDigest.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		internal override byte[] PRF(byte[] pkSeed, byte[] skSeed, Adrs adrs) {
			treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			treeDigest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			treeDigest.BlockUpdate(skSeed, 0, skSeed.Length);
			byte[] prf = new byte[N];
			treeDigest.OutputFinal(prf, 0, N);
			return prf;
		}

		public override byte[] PRF_msg(byte[] prf, byte[] randomiser, byte[] message) {
			treeDigest.BlockUpdate(prf, 0, prf.Length);
			treeDigest.BlockUpdate(randomiser, 0, randomiser.Length);
			treeDigest.BlockUpdate(message, 0, message.Length);
			byte[] @out = new byte[N];
			treeDigest.OutputFinal(@out, 0, @out.Length);
			return @out;
		}

		protected virtual byte[] Bitmask(byte[] pkSeed, Adrs adrs, byte[] m) {
			byte[] mask = new byte[m.Length];
			maskDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			maskDigest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			maskDigest.OutputFinal(mask, 0, mask.Length);
			Bytes.XorTo(m.Length, m, mask);
			return mask;
		}

		protected virtual byte[] Bitmask(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2) {
			byte[] mask = new byte[m1.Length + m2.Length];
			maskDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			maskDigest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			maskDigest.OutputFinal(mask, 0, mask.Length);
			Bytes.XorTo(m1.Length, m1, mask);
			Bytes.XorTo(m2.Length, m2, 0, mask, m1.Length);
			return mask;
		}
	}

	internal partial class HarakaSEngine : SphincsPlusEngine {
		internal HarakaSXof harakaSXof;

		internal HarakaS256Digest harakaS256Digest;

		internal HarakaS512Digest harakaS512Digest;

		public HarakaSEngine(bool robust, int n, uint w, uint d, int a, int k, uint h) : base(robust, n, unchecked((uint)(unchecked((int)(w)))), unchecked((uint)(unchecked((int)(d)))), a, k, unchecked((uint)(unchecked((int)(h))))) {
			int w_ = unchecked((int)(w));
			int d_ = unchecked((int)(d));
			int h_ = unchecked((int)(h));
		}

		internal override void Init(byte[] pkSeed) {
			harakaSXof = new HarakaSXof(pkSeed);
			harakaS256Digest = new HarakaS256Digest(harakaSXof);
			harakaS512Digest = new HarakaS512Digest(harakaSXof);
		}

		public override byte[] F(byte[] pkSeed, Adrs adrs, byte[] m1) {
			byte[] hash = new byte[32];
			harakaS512Digest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			if (robust) {
				harakaS256Digest.BlockUpdate(adrs.value, 0, adrs.value.Length);
				harakaS256Digest.DoFinal(hash, 0);
				Bytes.XorTo(m1.Length, m1, hash);
				harakaS512Digest.BlockUpdate(hash, 0, m1.Length);
			}
			else {
				harakaS512Digest.BlockUpdate(m1, 0, m1.Length);
			}
			// NOTE The digest implementation implicitly pads the input with zeros up to 64 length
			harakaS512Digest.DoFinal(hash, 0);
			return Arrays.CopyOf(hash, N);
		}

		public override byte[] DoH(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2) {
			byte[] rv = new byte[N];
			byte[] m = new byte[m1.Length + m2.Length];
			JavaSystem.Arraycopy(m1, 0, m, 0, m1.Length);
			JavaSystem.Arraycopy(m2, 0, m, m1.Length, m2.Length);
			m = Bitmask(adrs, m);
			harakaSXof.BlockUpdate(adrs.value, 0, adrs.value.Length);
			harakaSXof.BlockUpdate(m, 0, m.Length);
			harakaSXof.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		internal override IndexedDigest H_msg(byte[] prf, byte[] pkSeed, byte[] pkRoot, byte[] message) {
			int forsMsgBytes = ((A * K) + 7) >> 3;
			int leafBits = H / D;
			int treeBits = H - leafBits;
			int leafBytes = (leafBits + 7) >> 3;
			int treeBytes = (treeBits + 7) >> 3;
			byte[] @out = new byte[forsMsgBytes + leafBytes + treeBytes];
			harakaSXof.BlockUpdate(prf, 0, prf.Length);
			harakaSXof.BlockUpdate(pkRoot, 0, pkRoot.Length);
			harakaSXof.BlockUpdate(message, 0, message.Length);
			harakaSXof.OutputFinal(@out, 0, @out.Length);
			byte[] treeIndexBuf = new byte[8];
			JavaSystem.Arraycopy(@out, forsMsgBytes, treeIndexBuf, 8 - treeBytes, treeBytes);
			long treeIndex = Pack.BigEndianToLong(treeIndexBuf, 0);
			treeIndex &= (~0L) >>> (64 - treeBits);
			byte[] leafIndexBuf = new byte[4];
			JavaSystem.Arraycopy(@out, forsMsgBytes + treeBytes, leafIndexBuf, 4 - leafBytes, leafBytes);
			int leafIndex = Pack.BigEndianToInt(leafIndexBuf, 0);
			leafIndex &= (~0) >>> (32 - leafBits);
			return new IndexedDigest(unchecked((ulong)(treeIndex)), unchecked((uint)(leafIndex)), Arrays.CopyOfRange(@out, 0, forsMsgBytes));
		}

		public override byte[] T_l(byte[] pkSeed, Adrs adrs, byte[] m) {
			byte[] rv = new byte[N];
			m = Bitmask(adrs, m);
			harakaSXof.BlockUpdate(adrs.value, 0, adrs.value.Length);
			harakaSXof.BlockUpdate(m, 0, m.Length);
			harakaSXof.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		internal override byte[] PRF(byte[] pkSeed, byte[] skSeed, Adrs adrs) {
			byte[] rv = new byte[32];
			harakaS512Digest.BlockUpdate(adrs.value, 0, adrs.value.Length);
			harakaS512Digest.BlockUpdate(skSeed, 0, skSeed.Length);
			harakaS512Digest.DoFinal(rv, 0);
			return Arrays.CopyOf(rv, N);
		}

		public override byte[] PRF_msg(byte[] prf, byte[] randomiser, byte[] message) {
			byte[] rv = new byte[N];
			harakaSXof.BlockUpdate(prf, 0, prf.Length);
			harakaSXof.BlockUpdate(randomiser, 0, randomiser.Length);
			harakaSXof.BlockUpdate(message, 0, message.Length);
			harakaSXof.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		protected virtual byte[] Bitmask(Adrs adrs, byte[] m) {
			if (robust) {
				byte[] mask = new byte[m.Length];
				harakaSXof.BlockUpdate(adrs.value, 0, adrs.value.Length);
				harakaSXof.OutputFinal(mask, 0, mask.Length);
				Bytes.XorTo(m.Length, mask, m);
			}
			return m;
		}
	}
}
