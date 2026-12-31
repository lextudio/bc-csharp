namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IPqcParameters = Org.BouncyCastle.Crypto.Parameters.IPqcParameters;
using Integers = Org.BouncyCastle.Utilities.Integers;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;

public partial class LMOtsParameters : IPqcParameters {
	public const int reserved = 0;

	public static readonly LMOtsParameters sha256_n32_w1 = Create(0x01, 32, 1, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters sha256_n32_w2 = Create(0x02, 32, 2, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters sha256_n32_w4 = Create(0x03, 32, 4, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters sha256_n32_w8 = Create(0x04, 32, 8, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters sha256_n24_w1 = Create(0x05, 24, 1, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters sha256_n24_w2 = Create(0x06, 24, 2, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters sha256_n24_w4 = Create(0x07, 24, 4, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters sha256_n24_w8 = Create(0x08, 24, 8, INistObjectIdentifiers.IdSha256);

	public static readonly LMOtsParameters shake256_n32_w1 = Create(0x09, 32, 1, INistObjectIdentifiers.IdShake256Len);

	public static readonly LMOtsParameters shake256_n32_w2 = Create(0x0a, 32, 2, INistObjectIdentifiers.IdShake256Len);

	public static readonly LMOtsParameters shake256_n32_w4 = Create(0x0b, 32, 4, INistObjectIdentifiers.IdShake256Len);

	public static readonly LMOtsParameters shake256_n32_w8 = Create(0x0c, 32, 8, INistObjectIdentifiers.IdShake256Len);

	public static readonly LMOtsParameters shake256_n24_w1 = Create(0x0d, 24, 1, INistObjectIdentifiers.IdShake256Len);

	public static readonly LMOtsParameters shake256_n24_w2 = Create(0x0e, 24, 2, INistObjectIdentifiers.IdShake256Len);

	public static readonly LMOtsParameters shake256_n24_w4 = Create(0x0f, 24, 4, INistObjectIdentifiers.IdShake256Len);

	public static readonly LMOtsParameters shake256_n24_w8 = Create(0x10, 24, 8, INistObjectIdentifiers.IdShake256Len);

	internal sealed class HashMap_1 : HashMap<object, LMOtsParameters> {
		internal HashMap_1() {
			Init_();
		}

		private void Init_() {
			{
				Put(sha256_n32_w1.type, sha256_n32_w1);
				Put(sha256_n32_w2.type, sha256_n32_w2);
				Put(sha256_n32_w4.type, sha256_n32_w4);
				Put(sha256_n32_w8.type, sha256_n32_w8);
				Put(sha256_n24_w1.type, sha256_n24_w1);
				Put(sha256_n24_w2.type, sha256_n24_w2);
				Put(sha256_n24_w4.type, sha256_n24_w4);
				Put(sha256_n24_w8.type, sha256_n24_w8);
				Put(shake256_n32_w1.type, shake256_n32_w1);
				Put(shake256_n32_w2.type, shake256_n32_w2);
				Put(shake256_n32_w4.type, shake256_n32_w4);
				Put(shake256_n32_w8.type, shake256_n32_w8);
				Put(shake256_n24_w1.type, shake256_n24_w1);
				Put(shake256_n24_w2.type, shake256_n24_w2);
				Put(shake256_n24_w4.type, shake256_n24_w4);
				Put(shake256_n24_w8.type, shake256_n24_w8);
			}
		}
	}

	private static readonly Map<object, LMOtsParameters> suppliers = new HashMap_1();

	/// <summary>
	/// Build a parameter set from its defining values: the typecode, the hash length n and the Winternitz
	/// parameter w. The rest follows from n and w (RFC 8554 Appendix B): u = ceil(8n / w) chains carry the
	/// message digest, v = ceil((floor(log2(u * (2^w - 1))) + 1) / w) chains carry its checksum, p = u + v, the
	/// checksum is left-shifted by ls = 16 - v * w, and a signature is u32str(type) || C || y[0..p-1], i.e.
	/// 4 + n + p * n bytes.
	/// </summary>
	private static LMOtsParameters Create(int type, int n, int w, DerObjectIdentifier digestOID) {
		int u = (8 * n + w - 1) / w;
		int v = (Integers.BitLength(u * ((1 << w) - 1)) + w - 1) / w;
		// bitLength(x) == floor(log2(x)) + 1
		int p = u + v;
		int ls = 16 - v * w;
		int sigLen = 4 + n + p * n;
		return new LMOtsParameters(type, n, w, p, ls, sigLen, digestOID);
	}

	private readonly int type;

	private readonly int n;

	private readonly int w;

	private readonly int p;

	private readonly int ls;

	private readonly int sigLen;

	private readonly DerObjectIdentifier digestOID;

	/// <remarks>
	/// Deprecated. The parameter sets are the static fields of this class, looked up by
	/// <see cref="LMOtsParameters.GetParametersForType"/>; this class is not intended to be subclassed and this constructor will be
	/// made private.
	/// </remarks>
	protected LMOtsParameters(int type, int n, int w, int p, int ls, int sigLen, DerObjectIdentifier digestOID) {
		this.type = type;
		this.n = n;
		this.w = w;
		this.p = p;
		this.ls = ls;
		this.sigLen = sigLen;
		this.digestOID = digestOID;
	}

	/// <summary>The typecode identifies the parameter set: the rest of the values are derived from it.</summary>
	/// <remarks>
	/// The instances are interned - every lookup hands back one of the static fields - so this agrees with the
	/// reference equality it replaces. It states the intent instead of leaving callers to rely on the interning.
	/// </remarks>
	public override bool Equals(object obj) {
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is LMOtsParameters)) {
			return false;
		}
		LMOtsParameters that = (LMOtsParameters)obj;
		return type == that.type;
	}

	public override int GetHashCode() {
		return type;
	}

	public virtual int GetType() {
		return type;
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int W {
		get {
			return w;
		}
	}

	public virtual int P {
		get {
			return p;
		}
	}

	public virtual int Ls {
		get {
			return ls;
		}
	}

	public virtual int SigLen {
		get {
			return sigLen;
		}
	}

	/// <summary>
	/// Return the NIST security category of this parameter set: 3 for the SHA-256/192 and
	/// SHAKE256/192 sets (n = 24) and 5 for the SHA-256 and SHAKE256/256 sets (n = 32)
	/// (NIST IR 8547, Table 3).
	/// </summary>
	public virtual int SecurityCategory {
		get {
			return (n <= 24) ? 3 : 5;
		}
	}

	/// <summary>
	/// Return the classical security strength of this parameter set: 8 times the hash output
	/// length n, so 192 or 256 bits (NIST IR 8547, Table 3).
	/// </summary>
	public virtual int ClassicalSecurityStrength {
		get {
			return 8 * n;
		}
	}

	public virtual DerObjectIdentifier DigestOid {
		get {
			return digestOID;
		}
	}

	public static LMOtsParameters GetParametersForType(int type) {
		return suppliers.Get(type);
	}
}
