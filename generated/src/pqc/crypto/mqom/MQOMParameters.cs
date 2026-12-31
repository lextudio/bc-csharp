namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Parameter set descriptors for MQOM v2.1 ("MQ on my Mind"). Naming follows the
/// upstream <c>&lt;category&gt;-&lt;base-field&gt;-&lt;trade-off&gt;-&lt;variant&gt;</c>
/// convention used by <see href="https://github.com/mqom/mqom-v2">mqom-v2</see>.
/// </summary>
/// <remarks>
/// All 48 standardised parameter sets are declared here. Whether a given set
/// is wired through to a working engine is reported by
/// <see cref="MqomEngine.GetInstance">MQOMEngine.getInstance</see>; declaring the
/// constants up front lets callers reference parameter names independently of
/// the engine roadmap.
/// </remarks>
public partial class MqomParameters {
	public const int BaseFieldGf2 = 1;

	public const int BaseFieldGf4 = 2;

	public const int BaseFieldGf16 = 4;

	public const int BaseFieldGf256 = 8;

	public const int ExtFieldGf256 = 8;

	public const int ExtFieldGf65536 = 16;

	public const int TradeoffFast = 0;

	public const int TradeoffShort = 1;

	public const int VariantR3 = 3;

	public const int VariantR5 = 5;

	/* ---------- Category I (lambda = 128, Enc = AES-128) ---------- */
	public static readonly MqomParameters mqom2_cat1_gf2_fast_r3 = new MqomParameters("mqom2-cat1-gf2-fast-r3", 128, BaseFieldGf2, ExtFieldGf256, 160, 160, 17, 8, 20, 9, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat1_gf2_fast_r5 = new MqomParameters("mqom2-cat1-gf2-fast-r5", 128, BaseFieldGf2, ExtFieldGf256, 160, 160, 17, 8, 16, 9, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat1_gf2_short_r3 = new MqomParameters("mqom2-cat1-gf2-short-r3", 128, BaseFieldGf2, ExtFieldGf65536, 160, 160, 12, 11, 10, 8, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat1_gf2_short_r5 = new MqomParameters("mqom2-cat1-gf2-short-r5", 128, BaseFieldGf2, ExtFieldGf65536, 160, 160, 12, 11, 8, 8, TradeoffShort, VariantR5);

	public static readonly MqomParameters mqom2_cat1_gf16_fast_r3 = new MqomParameters("mqom2-cat1-gf16-fast-r3", 128, BaseFieldGf16, ExtFieldGf256, 56, 56, 17, 8, 28, 9, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat1_gf16_fast_r5 = new MqomParameters("mqom2-cat1-gf16-fast-r5", 128, BaseFieldGf16, ExtFieldGf256, 56, 56, 17, 8, 16, 9, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat1_gf16_short_r3 = new MqomParameters("mqom2-cat1-gf16-short-r3", 128, BaseFieldGf16, ExtFieldGf65536, 56, 56, 12, 11, 14, 8, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat1_gf16_short_r5 = new MqomParameters("mqom2-cat1-gf16-short-r5", 128, BaseFieldGf16, ExtFieldGf65536, 56, 56, 12, 11, 8, 8, TradeoffShort, VariantR5);

	public static readonly MqomParameters mqom2_cat1_gf256_fast_r3 = new MqomParameters("mqom2-cat1-gf256-fast-r3", 128, BaseFieldGf256, ExtFieldGf256, 48, 48, 17, 8, 48, 9, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat1_gf256_fast_r5 = new MqomParameters("mqom2-cat1-gf256-fast-r5", 128, BaseFieldGf256, ExtFieldGf256, 48, 48, 17, 8, 16, 9, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat1_gf256_short_r3 = new MqomParameters("mqom2-cat1-gf256-short-r3", 128, BaseFieldGf256, ExtFieldGf65536, 48, 48, 12, 11, 24, 8, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat1_gf256_short_r5 = new MqomParameters("mqom2-cat1-gf256-short-r5", 128, BaseFieldGf256, ExtFieldGf65536, 48, 48, 12, 11, 8, 8, TradeoffShort, VariantR5);

	/* ---------- Category III (lambda = 192, Enc = Rijndael-256 truncated) ---------- */
	public static readonly MqomParameters mqom2_cat3_gf2_fast_r3 = new MqomParameters("mqom2-cat3-gf2-fast-r3", 192, BaseFieldGf2, ExtFieldGf256, 240, 240, 27, 8, 30, 3, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat3_gf2_fast_r5 = new MqomParameters("mqom2-cat3-gf2-fast-r5", 192, BaseFieldGf2, ExtFieldGf256, 240, 240, 27, 8, 24, 3, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat3_gf2_short_r3 = new MqomParameters("mqom2-cat3-gf2-short-r3", 192, BaseFieldGf2, ExtFieldGf65536, 240, 240, 18, 11, 15, 12, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat3_gf2_short_r5 = new MqomParameters("mqom2-cat3-gf2-short-r5", 192, BaseFieldGf2, ExtFieldGf65536, 240, 240, 18, 11, 12, 12, TradeoffShort, VariantR5);

	public static readonly MqomParameters mqom2_cat3_gf16_fast_r3 = new MqomParameters("mqom2-cat3-gf16-fast-r3", 192, BaseFieldGf16, ExtFieldGf256, 84, 84, 27, 8, 42, 3, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat3_gf16_fast_r5 = new MqomParameters("mqom2-cat3-gf16-fast-r5", 192, BaseFieldGf16, ExtFieldGf256, 84, 84, 27, 8, 24, 3, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat3_gf16_short_r3 = new MqomParameters("mqom2-cat3-gf16-short-r3", 192, BaseFieldGf16, ExtFieldGf65536, 84, 84, 18, 11, 21, 12, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat3_gf16_short_r5 = new MqomParameters("mqom2-cat3-gf16-short-r5", 192, BaseFieldGf16, ExtFieldGf65536, 84, 84, 18, 11, 12, 12, TradeoffShort, VariantR5);

	public static readonly MqomParameters mqom2_cat3_gf256_fast_r3 = new MqomParameters("mqom2-cat3-gf256-fast-r3", 192, BaseFieldGf256, ExtFieldGf256, 72, 72, 27, 8, 72, 3, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat3_gf256_fast_r5 = new MqomParameters("mqom2-cat3-gf256-fast-r5", 192, BaseFieldGf256, ExtFieldGf256, 72, 72, 27, 8, 24, 3, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat3_gf256_short_r3 = new MqomParameters("mqom2-cat3-gf256-short-r3", 192, BaseFieldGf256, ExtFieldGf65536, 72, 72, 18, 11, 36, 12, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat3_gf256_short_r5 = new MqomParameters("mqom2-cat3-gf256-short-r5", 192, BaseFieldGf256, ExtFieldGf65536, 72, 72, 18, 11, 12, 12, TradeoffShort, VariantR5);

	/* ---------- Category V (lambda = 256, Enc = Rijndael-256) ---------- */
	public static readonly MqomParameters mqom2_cat5_gf2_fast_r3 = new MqomParameters("mqom2-cat5-gf2-fast-r3", 256, BaseFieldGf2, ExtFieldGf256, 320, 320, 36, 8, 40, 4, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat5_gf2_fast_r5 = new MqomParameters("mqom2-cat5-gf2-fast-r5", 256, BaseFieldGf2, ExtFieldGf256, 320, 320, 36, 8, 32, 4, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat5_gf2_short_r3 = new MqomParameters("mqom2-cat5-gf2-short-r3", 256, BaseFieldGf2, ExtFieldGf65536, 320, 320, 25, 11, 20, 6, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat5_gf2_short_r5 = new MqomParameters("mqom2-cat5-gf2-short-r5", 256, BaseFieldGf2, ExtFieldGf65536, 320, 320, 25, 11, 16, 6, TradeoffShort, VariantR5);

	public static readonly MqomParameters mqom2_cat5_gf16_fast_r3 = new MqomParameters("mqom2-cat5-gf16-fast-r3", 256, BaseFieldGf16, ExtFieldGf256, 116, 116, 36, 8, 58, 4, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat5_gf16_fast_r5 = new MqomParameters("mqom2-cat5-gf16-fast-r5", 256, BaseFieldGf16, ExtFieldGf256, 116, 116, 36, 8, 32, 4, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat5_gf16_short_r3 = new MqomParameters("mqom2-cat5-gf16-short-r3", 256, BaseFieldGf16, ExtFieldGf65536, 116, 116, 25, 11, 29, 6, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat5_gf16_short_r5 = new MqomParameters("mqom2-cat5-gf16-short-r5", 256, BaseFieldGf16, ExtFieldGf65536, 116, 116, 25, 11, 16, 6, TradeoffShort, VariantR5);

	public static readonly MqomParameters mqom2_cat5_gf256_fast_r3 = new MqomParameters("mqom2-cat5-gf256-fast-r3", 256, BaseFieldGf256, ExtFieldGf256, 96, 96, 36, 8, 96, 4, TradeoffFast, VariantR3);

	public static readonly MqomParameters mqom2_cat5_gf256_fast_r5 = new MqomParameters("mqom2-cat5-gf256-fast-r5", 256, BaseFieldGf256, ExtFieldGf256, 96, 96, 36, 8, 32, 4, TradeoffFast, VariantR5);

	public static readonly MqomParameters mqom2_cat5_gf256_short_r3 = new MqomParameters("mqom2-cat5-gf256-short-r3", 256, BaseFieldGf256, ExtFieldGf65536, 96, 96, 25, 11, 48, 6, TradeoffShort, VariantR3);

	public static readonly MqomParameters mqom2_cat5_gf256_short_r5 = new MqomParameters("mqom2-cat5-gf256-short-r5", 256, BaseFieldGf256, ExtFieldGf65536, 96, 96, 25, 11, 16, 6, TradeoffShort, VariantR5);

	private readonly string name;

	private readonly int securityBits;

	private readonly int baseFieldLog2;

	private readonly int extFieldLog2;

	private readonly int mqN;

	private readonly int mqM;

	private readonly int tau;

	private readonly int nbEvalsLog;

	private readonly int eta;

	private readonly int w;

	private readonly int tradeoff;

	private readonly int variant;

	private MqomParameters(string name, int securityBits, int baseFieldLog2, int extFieldLog2, int mqN, int mqM, int tau, int nbEvalsLog, int eta, int w, int tradeoff, int variant) {
		this.name = name;
		this.securityBits = securityBits;
		this.baseFieldLog2 = baseFieldLog2;
		this.extFieldLog2 = extFieldLog2;
		this.mqN = mqN;
		this.mqM = mqM;
		this.tau = tau;
		this.nbEvalsLog = nbEvalsLog;
		this.eta = eta;
		this.w = w;
		this.tradeoff = tradeoff;
		this.variant = variant;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int SecurityBits {
		get {
			return securityBits;
		}
	}

	public virtual int BaseFieldLog2 {
		get {
			return baseFieldLog2;
		}
	}

	public virtual int ExtFieldLog2 {
		get {
			return extFieldLog2;
		}
	}

	public virtual int Mu {
		get {
			return extFieldLog2 / baseFieldLog2;
		}
	}

	public virtual int MqN {
		get {
			return mqN;
		}
	}

	public virtual int MqM {
		get {
			return mqM;
		}
	}

	public virtual int Tau {
		get {
			return tau;
		}
	}

	public virtual int NbEvalsLog {
		get {
			return nbEvalsLog;
		}
	}

	public virtual int NbEvals {
		get {
			return 1 << nbEvalsLog;
		}
	}

	public virtual int FullTreeSize {
		get {
			return (1 << (nbEvalsLog + 1)) - 1;
		}
	}

	public virtual int Eta {
		get {
			return eta;
		}
	}

	public virtual int W {
		get {
			return w;
		}
	}

	public virtual int Tradeoff {
		get {
			return tradeoff;
		}
	}

	public virtual int Variant {
		get {
			return variant;
		}
	}

	public virtual int SeedSize {
		get {
			return securityBits / 8;
		}
	}

	public virtual int SaltSize {
		get {
			return securityBits / 8;
		}
	}

	public virtual int DigestSize {
		get {
			return 2 * securityBits / 8;
		}
	}

	public virtual int GetByteSizeFieldBase(int num) {
		return (num * baseFieldLog2) / 8;
	}

	public virtual int GetByteSizeFieldExt(int num) {
		return (num * extFieldLog2) / 8;
	}

	public virtual int PublicKeySize {
		get {
			return 2 * SeedSize + GetByteSizeFieldExt(mqM / Mu);
		}
	}

	public virtual int PrivateKeySize {
		get {
			return PublicKeySize + GetByteSizeFieldBase(mqN);
		}
	}

	public virtual int OpeningSize {
		get {
			return tau * (GetByteSizeFieldBase(mqN) - SeedSize + nbEvalsLog * SeedSize + DigestSize);
		}
	}

	public virtual int SignatureSize {
		get {
			return 4 + tau * GetByteSizeFieldBase(eta * Mu) + SaltSize + 2 * DigestSize + OpeningSize;
		}
	}
}
