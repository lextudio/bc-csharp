namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;

/// <summary>Parameter set for the Unbalanced Oil and Vinegar (UOV) signature scheme.</summary>
/// <remarks>
/// <para>
/// Tracks the OV / pqov NIST submission's four mathematical variants (uov-Is,
/// uov-Ip, uov-III, uov-V) × three key-encoding variants (classic, pkc,
/// pkc-skc), giving twelve named parameter sets. The math is shared within
/// a parameter-family; only the public/private-key serialization differs
/// between encoding variants:
/// </para><list type="bullet">
/// <item><description>classic: uncompressed pk = P1 || P2 || P3; uncompressed sk =
///     sk_seed || O || P1 || S (where S = F2).</description></item>
/// <item><description>pkc: compressed pk = pk_seed (16 bytes) || P3; uncompressed sk.</description></item>
/// <item><description>pkc-skc: compressed pk; sk = sk_seed (32 bytes) only.</description></item>
/// </list>
/// </remarks>
public partial class UovParameters {
	public const int Gf16 = 16;

	public const int Gf256 = 256;

	public const int VariantClassic = 0;

	public const int VariantPkc = 1;

	public const int VariantPkcSkc = 2;

	public const int SkSeedBytes = 32;

	public const int PkSeedBytes = 16;

	public const int SaltBytes = 16;

	public static readonly UovParameters uov_Is = new UovParameters("uov-is", Gf16, 160, 64, 32, VariantClassic);

	public static readonly UovParameters uov_Is_pkc = new UovParameters("uov-is-pkc", Gf16, 160, 64, 32, VariantPkc);

	public static readonly UovParameters uov_Is_pkc_skc = new UovParameters("uov-is-pkc-skc", Gf16, 160, 64, 32, VariantPkcSkc);

	public static readonly UovParameters uov_Ip = new UovParameters("uov-ip", Gf256, 112, 44, 32, VariantClassic);

	public static readonly UovParameters uov_Ip_pkc = new UovParameters("uov-ip-pkc", Gf256, 112, 44, 32, VariantPkc);

	public static readonly UovParameters uov_Ip_pkc_skc = new UovParameters("uov-ip-pkc-skc", Gf256, 112, 44, 32, VariantPkcSkc);

	public static readonly UovParameters uov_III = new UovParameters("uov-iii", Gf256, 184, 72, 48, VariantClassic);

	public static readonly UovParameters uov_III_pkc = new UovParameters("uov-iii-pkc", Gf256, 184, 72, 48, VariantPkc);

	public static readonly UovParameters uov_III_pkc_skc = new UovParameters("uov-iii-pkc-skc", Gf256, 184, 72, 48, VariantPkcSkc);

	public static readonly UovParameters uov_V = new UovParameters("uov-v", Gf256, 244, 96, 64, VariantClassic);

	public static readonly UovParameters uov_V_pkc = new UovParameters("uov-v-pkc", Gf256, 244, 96, 64, VariantPkc);

	public static readonly UovParameters uov_V_pkc_skc = new UovParameters("uov-v-pkc-skc", Gf256, 244, 96, 64, VariantPkcSkc);

	private readonly string name;

	private readonly int gfSize;

	private readonly int n;

	private readonly int m;

	private readonly int hashLen;

	private readonly int v;

	private readonly int variant;

	private UovParameters(string name, int gfSize, int n, int m, int hashLen, int variant) {
		this.name = name;
		this.gfSize = gfSize;
		this.n = n;
		this.m = m;
		this.hashLen = hashLen;
		this.v = n - m;
		this.variant = variant;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int GfSize {
		get {
			return gfSize;
		}
	}

	public virtual bool IsGF16 {
		get {
			return gfSize == Gf16;
		}
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int M {
		get {
			return m;
		}
	}

	public virtual int O {
		get {
			return m;
		}
	}

	public virtual int V {
		get {
			return v;
		}
	}

	public virtual int HashLen {
		get {
			return hashLen;
		}
	}

	public virtual int Variant {
		get {
			return variant;
		}
	}

	public virtual bool IsCompressedPublicKey {
		get {
			return variant != VariantClassic;
		}
	}

	public virtual bool IsCompressedSecretKey {
		get {
			return variant == VariantPkcSkc;
		}
	}

	public virtual int PackedBytes(int numElements) {
		return this.IsGF16 ? ((numElements + 1) >>> 1) : numElements;
	}

	public virtual int VByte {
		get {
			return PackedBytes(v);
		}
	}

	public virtual int OByte {
		get {
			return PackedBytes(m);
		}
	}

	public virtual int NByte {
		get {
			return PackedBytes(n);
		}
	}

	public virtual int MByte {
		get {
			return OByte;
		}
	}

	public virtual int SignatureBytes {
		get {
			return NByte + SaltBytes;
		}
	}

	public virtual int PkP1Bytes {
		get {
			return OByte * (v * (v + 1) / 2);
		}
	}

	public virtual int PkP2Bytes {
		get {
			return OByte * v * m;
		}
	}

	public virtual int PkP3Bytes {
		get {
			return OByte * (m * (m + 1) / 2);
		}
	}

	public virtual int ClassicPublicKeyBytes {
		get {
			return PkP1Bytes + PkP2Bytes + PkP3Bytes;
		}
	}

	public virtual int CompressedPublicKeyBytes {
		get {
			return PkSeedBytes + PkP3Bytes;
		}
	}

	public virtual int PublicKeyBytes {
		get {
			return this.IsCompressedPublicKey ? CompressedPublicKeyBytes : ClassicPublicKeyBytes;
		}
	}

	public virtual int OMapBytes {
		get {
			return VByte * m;
		}
	}

	public virtual int ClassicSecretKeyBytes {
		get {
			return SkSeedBytes + OMapBytes + PkP1Bytes + PkP2Bytes;
		}
	}

	public virtual int CompressedSecretKeyBytes {
		get {
			return SkSeedBytes;
		}
	}

	public virtual int SecretKeyBytes {
		get {
			return this.IsCompressedSecretKey ? CompressedSecretKeyBytes : ClassicSecretKeyBytes;
		}
	}
}
