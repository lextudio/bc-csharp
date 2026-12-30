namespace Org.BouncyCastle.Crypto.Signers.SlhDsa;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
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
using SlhDsaParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters;
using SlhDsaPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPrivateKeyParameters;
using SlhDsaPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters;

public abstract partial class SlhDsaEngine {
	internal readonly int N;

	internal readonly int WotsW;

	internal readonly int WotsLogW;

	internal readonly int WotsLen;

	internal readonly int WotsLen1;

	internal readonly int WotsLen2;

	internal readonly int D;

	internal readonly int A;

	// FORS_HEIGHT
	internal readonly int K;

	// FORS_TREES
	internal readonly int H;

	// FULL_HEIGHT
	internal readonly int HPrime;

	// H / D
	protected SlhDsaEngine(int n, int w, int d, int a, int k, int h) {
		this.N = n;
		/* SPX_WOTS_LEN2 is floor(log(len_1 * (w - 1)) / log(w)) + 1; we precompute */
		if (w == 16) {
			WotsLogW = 4;
			WotsLen1 = (8 * N / WotsLogW);
			if (N <= 8) {
				WotsLen2 = 2;
			}
			else if (N <= 136) {
				WotsLen2 = 3;
			}
			else if (N <= 256) {
				WotsLen2 = 4;
			}
			else {
				throw new System.ArgumentException("cannot precompute SPX_WOTS_LEN2 for n outside {2, .., 256}");
			}
		}
		else if (w == 256) {
			WotsLogW = 8;
			WotsLen1 = (8 * N / WotsLogW);
			if (N <= 1) {
				WotsLen2 = 1;
			}
			else if (N <= 256) {
				WotsLen2 = 2;
			}
			else {
				throw new System.ArgumentException("cannot precompute SPX_WOTS_LEN2 for n outside {2, .., 256}");
			}
		}
		else {
			throw new System.ArgumentException("wots_w assumed 16 or 256");
		}
		this.WotsW = w;
		this.WotsLen = WotsLen1 + WotsLen2;
		this.D = d;
		this.A = a;
		this.K = k;
		this.H = h;
		this.HPrime = h / d;
	}

	internal abstract void Init(byte[] pkSeed);

	public abstract byte[] F(byte[] pkSeed, Adrs adrs, byte[] m1);

	public abstract byte[] DoH(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2);

	internal abstract IndexedDigest HMsg(byte[] prf, byte[] pkSeed, byte[] pkRoot, byte[] msgPrefix, byte[] msg);

	public abstract byte[] T_l(byte[] pkSeed, Adrs adrs, byte[] m);

	internal abstract byte[] Prf(byte[] pkSeed, byte[] skSeed, Adrs adrs);

	public abstract byte[] PrfMsg(byte[] prf, byte[] randomiser, byte[] msgPrefix, byte[] msg);

	public partial class Sha2Engine : SlhDsaEngine {
		internal readonly HMac treeHMac;

		internal readonly Mgf1BytesGenerator mgf1;

		internal readonly byte[] hmacBuf;

		internal readonly IDigest msgDigest;

		internal readonly byte[] msgDigestBuf;

		internal readonly int bl;

		internal readonly IDigest sha256 = new Sha256Digest(CryptoServicePurpose.INTERNAL);

		internal byte[] sha256Buf;

		internal IMemoable msgMemo;

		internal IMemoable sha256Memo;

		public Sha2Engine(int n, int w, int d, int a, int k, int h) : base(n, w, d, a, k, h) {
			Init_();
			if (n == 16) {
				this.msgDigest = new Sha256Digest(CryptoServicePurpose.INTERNAL);
				this.treeHMac = new HMac(new Sha256Digest(CryptoServicePurpose.INTERNAL));
				this.mgf1 = new Mgf1BytesGenerator(new Sha256Digest(CryptoServicePurpose.INTERNAL));
				this.bl = 64;
			}
			else {
				this.msgDigest = new Sha512Digest(CryptoServicePurpose.INTERNAL);
				this.treeHMac = new HMac(new Sha512Digest(CryptoServicePurpose.INTERNAL));
				this.mgf1 = new Mgf1BytesGenerator(new Sha512Digest(CryptoServicePurpose.INTERNAL));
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
			((IMemoable)sha256).Reset(sha256Memo);
			UpdateCompressedAdrs(sha256, adrs);
			sha256.BlockUpdate(m1, 0, m1.Length);
			sha256.DoFinal(sha256Buf, 0);
			return Arrays.CopyOfRange(sha256Buf, 0, N);
		}

		public override byte[] DoH(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2) {
			((IMemoable)msgDigest).Reset(msgMemo);
			UpdateCompressedAdrs(msgDigest, adrs);
			msgDigest.BlockUpdate(m1, 0, m1.Length);
			msgDigest.BlockUpdate(m2, 0, m2.Length);
			msgDigest.DoFinal(msgDigestBuf, 0);
			return Arrays.CopyOfRange(msgDigestBuf, 0, N);
		}

		internal override IndexedDigest HMsg(byte[] prf, byte[] pkSeed, byte[] pkRoot, byte[] msgPrefix, byte[] msg) {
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
			if (msgPrefix != null) {
				msgDigest.BlockUpdate(msgPrefix, 0, msgPrefix.Length);
			}
			msgDigest.BlockUpdate(msg, 0, msg.Length);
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
			((IMemoable)msgDigest).Reset(msgMemo);
			UpdateCompressedAdrs(msgDigest, adrs);
			msgDigest.BlockUpdate(m, 0, m.Length);
			msgDigest.DoFinal(msgDigestBuf, 0);
			return Arrays.CopyOfRange(msgDigestBuf, 0, N);
		}

		internal override byte[] Prf(byte[] pkSeed, byte[] skSeed, Adrs adrs) {
			int n = skSeed.Length;
			((IMemoable)sha256).Reset(sha256Memo);
			UpdateCompressedAdrs(sha256, adrs);
			sha256.BlockUpdate(skSeed, 0, skSeed.Length);
			sha256.DoFinal(sha256Buf, 0);
			byte[] prf = Arrays.CopyOfRange(sha256Buf, 0, n);
			Arrays.Clear(sha256Buf);
			return prf;
		}

		public override byte[] PrfMsg(byte[] prf, byte[] randomiser, byte[] msgPrefix, byte[] msg) {
			KeyParameter key = new KeyParameter(prf);
			treeHMac.Init(key);
			treeHMac.BlockUpdate(randomiser, 0, randomiser.Length);
			if (msgPrefix != null) {
				treeHMac.BlockUpdate(msgPrefix, 0, msgPrefix.Length);
			}
			treeHMac.BlockUpdate(msg, 0, msg.Length);
			treeHMac.DoFinal(hmacBuf, 0);
			// key holds a copy of SK.prf; re-keying overwrites the key pads the HMAC keeps
			Arrays.Clear(key.GetKey());
			treeHMac.Init(key);
			return Arrays.CopyOfRange(hmacBuf, 0, N);
		}

		// Absorbs the 22-byte compressed ADRS directly into the digest, avoiding the
		// per-call byte[22] scratch + arraycopies the explicit compressedADRS() build used.
		// Byte-identical: the same four ranges are absorbed in the same order.
		internal void UpdateCompressedAdrs(IDigest digest, Adrs adrs) {
			byte[] value = adrs.m_value;
			digest.BlockUpdate(value, Adrs.OffsetLayer + 3, 1);
			// LSB layer address
			digest.BlockUpdate(value, Adrs.OffsetTree + 4, 8);
			// LS 8 bytes Tree address
			digest.BlockUpdate(value, Adrs.OffsetType + 3, 1);
			// LSB type
			digest.BlockUpdate(value, 20, 12);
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
			Mgf1BytesGenerator mgf1 = new Mgf1BytesGenerator(new Sha256Digest(CryptoServicePurpose.INTERNAL));
			mgf1.Init(new MgfParameters(key));
			mgf1.GenerateBytes(mask, 0, mask.Length);
			Bytes.XorTo(m.Length, m, mask);
			return mask;
		}

		private void Init_() {
			sha256Buf = new byte[sha256.GetDigestSize()];
		}
	}

	public partial class Shake256Engine : SlhDsaEngine {
		internal readonly IXof m_treeDigest;

		internal readonly IXof maskDigest;

		public Shake256Engine(int n, int w, int d, int a, int k, int h) : base(n, w, d, a, k, h) {
			this.m_treeDigest = new ShakeDigest(256, CryptoServicePurpose.INTERNAL);
			this.maskDigest = new ShakeDigest(256, CryptoServicePurpose.INTERNAL);
		}

		internal override void Init(byte[] pkSeed) {
		}

		public override byte[] F(byte[] pkSeed, Adrs adrs, byte[] m1) {
			byte[] mTheta = m1;
			byte[] rv = new byte[N];
			m_treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			m_treeDigest.BlockUpdate(adrs.m_value, 0, adrs.m_value.Length);
			m_treeDigest.BlockUpdate(mTheta, 0, mTheta.Length);
			m_treeDigest.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		public override byte[] DoH(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2) {
			byte[] rv = new byte[N];
			m_treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			m_treeDigest.BlockUpdate(adrs.m_value, 0, adrs.m_value.Length);
			m_treeDigest.BlockUpdate(m1, 0, m1.Length);
			m_treeDigest.BlockUpdate(m2, 0, m2.Length);
			m_treeDigest.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		internal override IndexedDigest HMsg(byte[] R, byte[] pkSeed, byte[] pkRoot, byte[] msgPrefix, byte[] msg) {
			int forsMsgBytes = ((A * K) + 7) / 8;
			int leafBits = H / D;
			int treeBits = H - leafBits;
			int leafBytes = (leafBits + 7) / 8;
			int treeBytes = (treeBits + 7) / 8;
			int m = forsMsgBytes + leafBytes + treeBytes;
			byte[] @out = new byte[m];
			m_treeDigest.BlockUpdate(R, 0, R.Length);
			m_treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			m_treeDigest.BlockUpdate(pkRoot, 0, pkRoot.Length);
			if (msgPrefix != null) {
				m_treeDigest.BlockUpdate(msgPrefix, 0, msgPrefix.Length);
			}
			m_treeDigest.BlockUpdate(msg, 0, msg.Length);
			m_treeDigest.OutputFinal(@out, 0, @out.Length);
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
			byte[] rv = new byte[N];
			m_treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			m_treeDigest.BlockUpdate(adrs.m_value, 0, adrs.m_value.Length);
			m_treeDigest.BlockUpdate(mTheta, 0, mTheta.Length);
			m_treeDigest.OutputFinal(rv, 0, rv.Length);
			return rv;
		}

		internal override byte[] Prf(byte[] pkSeed, byte[] skSeed, Adrs adrs) {
			m_treeDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			m_treeDigest.BlockUpdate(adrs.m_value, 0, adrs.m_value.Length);
			m_treeDigest.BlockUpdate(skSeed, 0, skSeed.Length);
			byte[] prf = new byte[N];
			m_treeDigest.OutputFinal(prf, 0, N);
			return prf;
		}

		public override byte[] PrfMsg(byte[] prf, byte[] randomiser, byte[] msgPrefix, byte[] msg) {
			m_treeDigest.BlockUpdate(prf, 0, prf.Length);
			m_treeDigest.BlockUpdate(randomiser, 0, randomiser.Length);
			if (msgPrefix != null) {
				m_treeDigest.BlockUpdate(msgPrefix, 0, msgPrefix.Length);
			}
			m_treeDigest.BlockUpdate(msg, 0, msg.Length);
			byte[] @out = new byte[N];
			m_treeDigest.OutputFinal(@out, 0, @out.Length);
			return @out;
		}

		protected virtual byte[] Bitmask(byte[] pkSeed, Adrs adrs, byte[] m) {
			byte[] mask = new byte[m.Length];
			maskDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			maskDigest.BlockUpdate(adrs.m_value, 0, adrs.m_value.Length);
			maskDigest.OutputFinal(mask, 0, mask.Length);
			Bytes.XorTo(m.Length, m, mask);
			return mask;
		}

		protected virtual byte[] Bitmask(byte[] pkSeed, Adrs adrs, byte[] m1, byte[] m2) {
			byte[] mask = new byte[m1.Length + m2.Length];
			maskDigest.BlockUpdate(pkSeed, 0, pkSeed.Length);
			maskDigest.BlockUpdate(adrs.m_value, 0, adrs.m_value.Length);
			maskDigest.OutputFinal(mask, 0, mask.Length);
			Bytes.XorTo(m1.Length, m1, mask);
			Bytes.XorTo(m2.Length, m2, 0, mask, m1.Length);
			return mask;
		}
	}

	public static AsymmetricCipherKeyPair ImplGenerateKeyPair(SlhDsaParameters @params, byte[] skSeed, byte[] skPrf, byte[] pkSeed) {
		SlhDsaEngine engine = @params.GetEngine();
		engine.Init(pkSeed);
		byte[] pkRoot = (new HT(engine, skSeed, pkSeed)).PKGen();
		return new AsymmetricCipherKeyPair(new SlhDsaPublicKeyParameters(@params, Arrays.Concatenate(pkSeed, pkRoot)), new SlhDsaPrivateKeyParameters(@params, skSeed, skPrf, pkSeed, pkRoot));
	}

	public static bool InternalVerifySignature(SlhDsaParameters @params, byte[] pkSeed, byte[] pkRoot, byte[] msgPrefix, byte[] msg, byte[] signature) {
		//# Input: Message M, signature SIG, public key PK
		//# Output: Boolean
		// init
		SlhDsaEngine engine = @params.GetEngine();
		engine.Init(pkSeed);
		Adrs adrs = new Adrs();
		if (((1 + engine.K * (1 + engine.A) + engine.H + engine.D * engine.WotsLen) * engine.N) != signature.Length) {
			return false;
		}
		SIG sig = new SIG(engine.N, engine.K, engine.A, engine.D, engine.HPrime, engine.WotsLen, signature);
		byte[] R = sig.GetR();
		SIG_Fors[] sig_fors = sig.GetSIG_FORS();
		SIG_Xmss[] SIG_HT = sig.GetSIG_HT();
		// compute message digest and index
		IndexedDigest idxDigest = engine.HMsg(R, pkSeed, pkRoot, msgPrefix, msg);
		byte[] mHash = idxDigest.m_digest;
		long idx_tree = idxDigest.idx_tree;
		int idx_leaf = idxDigest.idx_leaf;
		// compute FORS public key
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.ForsTree)));
		adrs.SetLayerAddress(unchecked((uint)(0)));
		adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
		adrs.SetKeyPairAddress(unchecked((uint)(idx_leaf)));
		byte[] PK_FORS = (new Fors(engine)).PKFromSig(sig_fors, mHash, pkSeed, adrs);
		// verify HT signature
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.Tree)));
		adrs.SetLayerAddress(unchecked((uint)(0)));
		adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
		adrs.SetKeyPairAddress(unchecked((uint)(idx_leaf)));
		HT ht = new HT(engine, null, pkSeed);
		return ht.Verify(PK_FORS, SIG_HT, pkSeed, idx_tree, idx_leaf, pkRoot);
	}

	public static byte[] InternalGenerateSignature(SlhDsaParameters @params, byte[] skSeed, byte[] skPrf, byte[] pkSeed, byte[] pkRoot, byte[] msgPrefix, byte[] msg, byte[] optRand) {
		SlhDsaEngine engine = @params.GetEngine();
		engine.Init(pkSeed);
		Fors fors = new Fors(engine);
		byte[] R = engine.PrfMsg(skPrf, optRand, msgPrefix, msg);
		IndexedDigest idxDigest = engine.HMsg(R, pkSeed, pkRoot, msgPrefix, msg);
		byte[] mHash = idxDigest.m_digest;
		long idx_tree = idxDigest.idx_tree;
		int idx_leaf = idxDigest.idx_leaf;
		// FORS sign
		Adrs adrs = new Adrs();
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.ForsTree)));
		adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
		adrs.SetKeyPairAddress(unchecked((uint)(idx_leaf)));
		SIG_Fors[] sig_fors = fors.Sign(mHash, skSeed, pkSeed, adrs);
		// get FORS public key - spec shows M?
		adrs = new Adrs();
		adrs.SetTypeAndClear(unchecked((uint)(Adrs.ForsTree)));
		adrs.SetTreeAddress(unchecked((ulong)(idx_tree)));
		adrs.SetKeyPairAddress(unchecked((uint)(idx_leaf)));
		byte[] PK_FORS = fors.PKFromSig(sig_fors, mHash, pkSeed, adrs);
		// sign FORS public key with HT
		Adrs treeAdrs = new Adrs();
		treeAdrs.SetTypeAndClear(unchecked((uint)(Adrs.Tree)));
		HT ht = new HT(engine, skSeed, pkSeed);
		byte[] SIG_HT = ht.Sign(PK_FORS, idx_tree, idx_leaf);
		byte[][] sigComponents = new byte[sig_fors.Length + 2][];
		sigComponents[0] = R;
		for (int i = 0; i != sig_fors.Length; i++) {
			sigComponents[1 + i] = Arrays.Concatenate(sig_fors[i].sk, Arrays.Concatenate(sig_fors[i].authPath));
		}
		sigComponents[sigComponents.Length - 1] = SIG_HT;
		return Arrays.Concatenate(sigComponents);
	}
}
