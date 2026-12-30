namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IPqcParameters = Org.BouncyCastle.Crypto.Parameters.IPqcParameters;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;

public partial class LMSigParameters : IPqcParameters {
	public static readonly LMSigParameters lms_sha256_n32_h5 = Create(0x05, 32, 5, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n32_h10 = Create(0x06, 32, 10, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n32_h15 = Create(0x07, 32, 15, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n32_h20 = Create(0x08, 32, 20, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n32_h25 = Create(0x09, 32, 25, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n24_h5 = Create(0x0a, 24, 5, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n24_h10 = Create(0x0b, 24, 10, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n24_h15 = Create(0x0c, 24, 15, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n24_h20 = Create(0x0d, 24, 20, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_sha256_n24_h25 = Create(0x0e, 24, 25, NistObjectIdentifiers.IdSha256);

	public static readonly LMSigParameters lms_shake256_n32_h5 = Create(0x0f, 32, 5, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n32_h10 = Create(0x10, 32, 10, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n32_h15 = Create(0x11, 32, 15, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n32_h20 = Create(0x12, 32, 20, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n32_h25 = Create(0x13, 32, 25, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n24_h5 = Create(0x14, 24, 5, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n24_h10 = Create(0x15, 24, 10, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n24_h15 = Create(0x16, 24, 15, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n24_h20 = Create(0x17, 24, 20, NistObjectIdentifiers.IdShake256Len);

	public static readonly LMSigParameters lms_shake256_n24_h25 = Create(0x18, 24, 25, NistObjectIdentifiers.IdShake256Len);

	internal sealed class HashMap_1 : HashMap<object, LMSigParameters> {
		internal HashMap_1() {
			Init_();
		}

		private void Init_() {
			{
				Put(lms_sha256_n32_h5.type, lms_sha256_n32_h5);
				Put(lms_sha256_n32_h10.type, lms_sha256_n32_h10);
				Put(lms_sha256_n32_h15.type, lms_sha256_n32_h15);
				Put(lms_sha256_n32_h20.type, lms_sha256_n32_h20);
				Put(lms_sha256_n32_h25.type, lms_sha256_n32_h25);
				Put(lms_sha256_n24_h5.type, lms_sha256_n24_h5);
				Put(lms_sha256_n24_h10.type, lms_sha256_n24_h10);
				Put(lms_sha256_n24_h15.type, lms_sha256_n24_h15);
				Put(lms_sha256_n24_h20.type, lms_sha256_n24_h20);
				Put(lms_sha256_n24_h25.type, lms_sha256_n24_h25);
				Put(lms_shake256_n32_h5.type, lms_shake256_n32_h5);
				Put(lms_shake256_n32_h10.type, lms_shake256_n32_h10);
				Put(lms_shake256_n32_h15.type, lms_shake256_n32_h15);
				Put(lms_shake256_n32_h20.type, lms_shake256_n32_h20);
				Put(lms_shake256_n32_h25.type, lms_shake256_n32_h25);
				Put(lms_shake256_n24_h5.type, lms_shake256_n24_h5);
				Put(lms_shake256_n24_h10.type, lms_shake256_n24_h10);
				Put(lms_shake256_n24_h15.type, lms_shake256_n24_h15);
				Put(lms_shake256_n24_h20.type, lms_shake256_n24_h20);
				Put(lms_shake256_n24_h25.type, lms_shake256_n24_h25);
			}
		}
	}

	private static Map<object, LMSigParameters> paramBuilders = new HashMap_1();

	private static LMSigParameters Create(int type, int m, int h, DerObjectIdentifier digestOid) {
		return new LMSigParameters(type, m, h, digestOid);
	}

	private readonly int type;

	private readonly int m;

	private readonly int h;

	private readonly DerObjectIdentifier digestOid;

	/*
	 * @deprecated The parameter sets are the static fields of this class, looked up by
	 * {@link #getParametersForType(int)}; this class is not intended to be subclassed and this constructor will be
	 * made private.
	 */
	protected LMSigParameters(int type, int m, int h, DerObjectIdentifier digestOid) {
		this.type = type;
		this.m = m;
		this.h = h;
		this.digestOid = digestOid;
	}

	/*
	 * The typecode identifies the parameter set: the rest of the values are derived from it.
	 * <p>
	 * The instances are interned - every lookup hands back one of the static fields - so this agrees with the
	 * reference equality it replaces. It states the intent instead of leaving callers to rely on the interning.
	 */
	public override bool Equals(object obj) {
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is LMSigParameters)) {
			return false;
		}
		LMSigParameters that = (LMSigParameters)obj;
		return type == that.type;
	}

	public override int GetHashCode() {
		return type;
	}

	public virtual int GetType() {
		return type;
	}

	public virtual int H {
		get {
			return h;
		}
	}

	/*
	 * Return the NIST security category of this parameter set: 3 for the SHA-256/192 and
	 * SHAKE256/192 sets (m = 24) and 5 for the SHA-256 and SHAKE256/256 sets (m = 32)
	 * (NIST IR 8547, Table 3).
	 */
	public virtual int GetSecurityCategory() {
		return (m <= 24) ? 3 : 5;
	}

	/*
	 * Return the classical security strength of this parameter set: 8 times the hash output
	 * length m, so 192 or 256 bits (NIST IR 8547, Table 3).
	 */
	public virtual int GetClassicalSecurityStrength() {
		return 8 * m;
	}

	public virtual int M {
		get {
			return m;
		}
	}

	public virtual DerObjectIdentifier DigestOid {
		get {
			return digestOid;
		}
	}

	public static LMSigParameters GetParametersForType(int type) {
		return paramBuilders.Get(type);
	}
}
