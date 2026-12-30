namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using CryptoProObjectIdentifiers = Org.BouncyCastle.Asn1.CryptoPro.CryptoProObjectIdentifiers;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using GMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.GMObjectIdentifiers;
using IRosstandartObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Rosstandart.IRosstandartObjectIdentifiers;
using Integers = Org.BouncyCastle.Utilities.Integers;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;

/*
 * Configuration class for a PBKDF using PKCS#5 Scheme 2.
 */
public partial class Pbkdf2Config : PbkdfConfig {
	/*
	 * AlgorithmIdentifier for a PRF using HMac with SHA-1
	 */
	public static readonly AlgorithmIdentifier PRF_SHA1;

	/*
	 * AlgorithmIdentifier for a PRF using HMac with SHA-256
	 */
	public static readonly AlgorithmIdentifier PRF_SHA256;

	/*
	 * AlgorithmIdentifier for a PRF using HMac with SHA-512
	 */
	public static readonly AlgorithmIdentifier PRF_SHA512;

	/*
	 * AlgorithmIdentifier for a PRF using HMac with SHA3-256
	 */
	public static readonly AlgorithmIdentifier PRF_SHA3_256;

	/*
	 * AlgorithmIdentifier for a PRF using SHA3-512
	 */
	public static readonly AlgorithmIdentifier PRF_SHA3_512;

	private static readonly Map<object, object> PRFS_SALT;

	internal static int GetSaltSize(DerObjectIdentifier algorithm) {
		if (!PRFS_SALT.ContainsKey(algorithm)) {
			throw new System.InvalidOperationException("no salt size for algorithm: " + algorithm);
		}
		return ((int?)PRFS_SALT.Get(algorithm)).IntValue();
	}

	public partial class Builder {
		internal int iterationCount = 1024;

		internal int saltLength = -1;

		internal AlgorithmIdentifier prf = PRF_SHA1;

		/*
		 * Base constructor.
		 *
		 * This configures the builder to use an iteration count of 1024, and the HMacSHA1 PRF.
		 */
		public Builder() {
		}

		/*
		 * Set the iteration count for the PBE calculation.
		 *
		 * @param iterationCount the iteration count to apply to the key creation.
		 * @return the current builder.
		 */
		public virtual Pbkdf2Config.Builder WithIterationCount(int iterationCount) {
			this.iterationCount = iterationCount;
			return this;
		}

		/*
		 * Set the PRF to use for key generation. By default this is HmacSHA1.
		 *
		 * @param prf algorithm id for PRF.
		 * @return the current builder.
		 */
		public virtual Pbkdf2Config.Builder WithPRF(AlgorithmIdentifier prf) {
			this.prf = prf;
			return this;
		}

		/*
		 * Set the length of the salt to use.
		 *
		 * @param saltLength the length of the salt (in octets) to use.
		 * @return the current builder.
		 */
		public virtual Pbkdf2Config.Builder WithSaltLength(int saltLength) {
			this.saltLength = saltLength;
			return this;
		}

		public virtual Pbkdf2Config Build() {
			return new Pbkdf2Config(this);
		}
	}

	private readonly int iterationCount;

	private readonly int saltLength;

	private readonly AlgorithmIdentifier prf;

	private Pbkdf2Config(Pbkdf2Config.Builder builder) : base(PkcsObjectIdentifiers.IdPbkdf2) {
		this.iterationCount = builder.iterationCount;
		this.prf = builder.prf;
		if (builder.saltLength < 0) {
			this.saltLength = GetSaltSize(prf.Algorithm);
		}
		else {
			this.saltLength = builder.saltLength;
		}
	}

	public virtual int GetIterationCount() {
		return iterationCount;
	}

	public virtual AlgorithmIdentifier GetPRF() {
		return prf;
	}

	public virtual int GetSaltLength() {
		return saltLength;
	}

	static Pbkdf2Config() {
		PRF_SHA1 = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdHmacWithSha1, DerNull.Instance);
		PRF_SHA256 = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);
		PRF_SHA512 = new AlgorithmIdentifier(PkcsObjectIdentifiers.IdHmacWithSha512, DerNull.Instance);
		PRF_SHA3_256 = new AlgorithmIdentifier(NistObjectIdentifiers.IdHMacWithSha3_256, DerNull.Instance);
		PRF_SHA3_512 = new AlgorithmIdentifier(NistObjectIdentifiers.IdHMacWithSha3_512, DerNull.Instance);
		PRFS_SALT = new HashMap<object, object>();
		{
			PRFS_SALT.Put(PkcsObjectIdentifiers.IdHmacWithSha1, Integers.ValueOf(20));
			PRFS_SALT.Put(PkcsObjectIdentifiers.IdHmacWithSha256, Integers.ValueOf(32));
			PRFS_SALT.Put(PkcsObjectIdentifiers.IdHmacWithSha512, Integers.ValueOf(64));
			PRFS_SALT.Put(PkcsObjectIdentifiers.IdHmacWithSha224, Integers.ValueOf(28));
			PRFS_SALT.Put(PkcsObjectIdentifiers.IdHmacWithSha384, Integers.ValueOf(48));
			PRFS_SALT.Put(NistObjectIdentifiers.IdHMacWithSha3_224, Integers.ValueOf(28));
			PRFS_SALT.Put(NistObjectIdentifiers.IdHMacWithSha3_256, Integers.ValueOf(32));
			PRFS_SALT.Put(NistObjectIdentifiers.IdHMacWithSha3_384, Integers.ValueOf(48));
			PRFS_SALT.Put(NistObjectIdentifiers.IdHMacWithSha3_512, Integers.ValueOf(64));
			PRFS_SALT.Put(CryptoProObjectIdentifiers.GostR3411Hmac, Integers.ValueOf(32));
			PRFS_SALT.Put(IRosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_256, Integers.ValueOf(32));
			PRFS_SALT.Put(IRosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_512, Integers.ValueOf(64));
			PRFS_SALT.Put(GMObjectIdentifiers.hmac_sm3, Integers.ValueOf(32));
		}
	}
}
