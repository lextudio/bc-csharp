namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;

/*
 * Parameter set for the Unbalanced Oil and Vinegar (UOV) signature scheme.
 * <p>
 * Tracks the OV / pqov NIST submission's four mathematical variants (uov-Is,
 * uov-Ip, uov-III, uov-V) × three key-encoding variants (classic, pkc,
 * pkc-skc), giving twelve named parameter sets. The math is shared within
 * a parameter-family; only the public/private-key serialization differs
 * between encoding variants:
 * <ul>
 * <li><b>classic</b>: uncompressed pk = P1 || P2 || P3; uncompressed sk =
 *     sk_seed || O || P1 || S (where S = F2).</li>
 * <li><b>pkc</b>: compressed pk = pk_seed (16 bytes) || P3; uncompressed sk.</li>
 * <li><b>pkc-skc</b>: compressed pk; sk = sk_seed (32 bytes) only.</li>
 * </ul>
 */
public partial class UovParameters {
	public const int GF_16 = 16;

	public const int GF_256 = 256;

	public const int VARIANT_CLASSIC = 0;

	public const int VARIANT_PKC = 1;

	public const int VARIANT_PKC_SKC = 2;

	public const int SK_SEED_BYTES = 32;

	public const int PK_SEED_BYTES = 16;

	public const int SALT_BYTES = 16;

	public static readonly UovParameters uov_Is = new UovParameters("uov-is", GF_16, 160, 64, 32, VARIANT_CLASSIC);

	public static readonly UovParameters uov_Is_pkc = new UovParameters("uov-is-pkc", GF_16, 160, 64, 32, VARIANT_PKC);

	public static readonly UovParameters uov_Is_pkc_skc = new UovParameters("uov-is-pkc-skc", GF_16, 160, 64, 32, VARIANT_PKC_SKC);

	public static readonly UovParameters uov_Ip = new UovParameters("uov-ip", GF_256, 112, 44, 32, VARIANT_CLASSIC);

	public static readonly UovParameters uov_Ip_pkc = new UovParameters("uov-ip-pkc", GF_256, 112, 44, 32, VARIANT_PKC);

	public static readonly UovParameters uov_Ip_pkc_skc = new UovParameters("uov-ip-pkc-skc", GF_256, 112, 44, 32, VARIANT_PKC_SKC);

	public static readonly UovParameters uov_III = new UovParameters("uov-iii", GF_256, 184, 72, 48, VARIANT_CLASSIC);

	public static readonly UovParameters uov_III_pkc = new UovParameters("uov-iii-pkc", GF_256, 184, 72, 48, VARIANT_PKC);

	public static readonly UovParameters uov_III_pkc_skc = new UovParameters("uov-iii-pkc-skc", GF_256, 184, 72, 48, VARIANT_PKC_SKC);

	public static readonly UovParameters uov_V = new UovParameters("uov-v", GF_256, 244, 96, 64, VARIANT_CLASSIC);

	public static readonly UovParameters uov_V_pkc = new UovParameters("uov-v-pkc", GF_256, 244, 96, 64, VARIANT_PKC);

	public static readonly UovParameters uov_V_pkc_skc = new UovParameters("uov-v-pkc-skc", GF_256, 244, 96, 64, VARIANT_PKC_SKC);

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

	public virtual string GetName() {
		return name;
	}

	public virtual int GetGfSize() {
		return gfSize;
	}

	public virtual bool IsGF16() {
		return gfSize == GF_16;
	}

	public virtual int GetN() {
		return n;
	}

	public virtual int GetM() {
		return m;
	}

	public virtual int GetO() {
		return m;
	}

	public virtual int GetV() {
		return v;
	}

	public virtual int GetHashLen() {
		return hashLen;
	}

	public virtual int GetVariant() {
		return variant;
	}

	public virtual bool IsCompressedPublicKey() {
		return variant != VARIANT_CLASSIC;
	}

	public virtual bool IsCompressedSecretKey() {
		return variant == VARIANT_PKC_SKC;
	}

	public virtual int PackedBytes(int numElements) {
		return IsGF16() ? ((numElements + 1) >>> 1) : numElements;
	}

	public virtual int GetVByte() {
		return PackedBytes(v);
	}

	public virtual int GetOByte() {
		return PackedBytes(m);
	}

	public virtual int GetNByte() {
		return PackedBytes(n);
	}

	public virtual int GetMByte() {
		return GetOByte();
	}

	public virtual int GetSignatureBytes() {
		return GetNByte() + SALT_BYTES;
	}

	public virtual int GetPkP1Bytes() {
		return GetOByte() * (v * (v + 1) / 2);
	}

	public virtual int GetPkP2Bytes() {
		return GetOByte() * v * m;
	}

	public virtual int GetPkP3Bytes() {
		return GetOByte() * (m * (m + 1) / 2);
	}

	public virtual int GetClassicPublicKeyBytes() {
		return GetPkP1Bytes() + GetPkP2Bytes() + GetPkP3Bytes();
	}

	public virtual int GetCompressedPublicKeyBytes() {
		return PK_SEED_BYTES + GetPkP3Bytes();
	}

	public virtual int GetPublicKeyBytes() {
		return IsCompressedPublicKey() ? GetCompressedPublicKeyBytes() : GetClassicPublicKeyBytes();
	}

	public virtual int GetOMapBytes() {
		return GetVByte() * m;
	}

	public virtual int GetClassicSecretKeyBytes() {
		return SK_SEED_BYTES + GetOMapBytes() + GetPkP1Bytes() + GetPkP2Bytes();
	}

	public virtual int GetCompressedSecretKeyBytes() {
		return SK_SEED_BYTES;
	}

	public virtual int GetSecretKeyBytes() {
		return IsCompressedSecretKey() ? GetCompressedSecretKeyBytes() : GetClassicSecretKeyBytes();
	}
}
