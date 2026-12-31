namespace Org.BouncyCastle.Crypto.Utilities;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using ICryptoProObjectIdentifiers = Org.BouncyCastle.Asn1.CryptoPro.ICryptoProObjectIdentifiers;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IGMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.IGMObjectIdentifiers;
using IRosstandartObjectIdentifiers = Org.BouncyCastle.Internal.Asn1.Rosstandart.IRosstandartObjectIdentifiers;
using Integers = Org.BouncyCastle.Utilities.Integers;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;

/// <summary>Configuration class for a PBKDF using PKCS#5 Scheme 2.</summary>
public partial class Pbkdf2Config : PbkdfConfig {
	/// <summary>AlgorithmIdentifier for a PRF using HMac with SHA-1</summary>
	public static readonly AlgorithmIdentifier PrfSha1;

	/// <summary>AlgorithmIdentifier for a PRF using HMac with SHA-256</summary>
	public static readonly AlgorithmIdentifier PrfSha256;

	/// <summary>AlgorithmIdentifier for a PRF using HMac with SHA-512</summary>
	public static readonly AlgorithmIdentifier PrfSha512;

	/// <summary>AlgorithmIdentifier for a PRF using HMac with SHA3-256</summary>
	public static readonly AlgorithmIdentifier PrfSha3_256;

	/// <summary>AlgorithmIdentifier for a PRF using SHA3-512</summary>
	public static readonly AlgorithmIdentifier PrfSha3_512;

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

		internal AlgorithmIdentifier prf = PrfSha1;

		/// <summary>
		/// Base constructor.
		///
		/// This configures the builder to use an iteration count of 1024, and the HMacSHA1 PRF.
		/// </summary>
		public Builder() {
		}

		/// <summary>Set the iteration count for the PBE calculation.</summary>
		/// <param name="iterationCount">the iteration count to apply to the key creation.</param>
		/// <returns>the current builder.</returns>
		public virtual Pbkdf2Config.Builder WithIterationCount(int iterationCount) {
			this.iterationCount = iterationCount;
			return this;
		}

		/// <summary>Set the PRF to use for key generation. By default this is HmacSHA1.</summary>
		/// <param name="prf">algorithm id for PRF.</param>
		/// <returns>the current builder.</returns>
		public virtual Pbkdf2Config.Builder WithPRF(AlgorithmIdentifier prf) {
			this.prf = prf;
			return this;
		}

		/// <summary>Set the length of the salt to use.</summary>
		/// <param name="saltLength">the length of the salt (in octets) to use.</param>
		/// <returns>the current builder.</returns>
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

	private Pbkdf2Config(Pbkdf2Config.Builder builder) : base(IPkcsObjectIdentifiers.IdPbkdf2) {
		this.iterationCount = builder.iterationCount;
		this.prf = builder.prf;
		if (builder.saltLength < 0) {
			this.saltLength = GetSaltSize(prf.Algorithm);
		}
		else {
			this.saltLength = builder.saltLength;
		}
	}

	public virtual int IterationCount {
		get {
			return iterationCount;
		}
	}

	public virtual AlgorithmIdentifier PRF {
		get {
			return prf;
		}
	}

	public virtual int SaltLength {
		get {
			return saltLength;
		}
	}

	static Pbkdf2Config() {
		PrfSha1 = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdHmacWithSha1, DerNull.Instance);
		PrfSha256 = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);
		PrfSha512 = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdHmacWithSha512, DerNull.Instance);
		PrfSha3_256 = new AlgorithmIdentifier(INistObjectIdentifiers.IdHMacWithSha3_256, DerNull.Instance);
		PrfSha3_512 = new AlgorithmIdentifier(INistObjectIdentifiers.IdHMacWithSha3_512, DerNull.Instance);
		PRFS_SALT = new HashMap<object, object>();
		{
			PRFS_SALT.Put(IPkcsObjectIdentifiers.IdHmacWithSha1, Integers.ValueOf(20));
			PRFS_SALT.Put(IPkcsObjectIdentifiers.IdHmacWithSha256, Integers.ValueOf(32));
			PRFS_SALT.Put(IPkcsObjectIdentifiers.IdHmacWithSha512, Integers.ValueOf(64));
			PRFS_SALT.Put(IPkcsObjectIdentifiers.IdHmacWithSha224, Integers.ValueOf(28));
			PRFS_SALT.Put(IPkcsObjectIdentifiers.IdHmacWithSha384, Integers.ValueOf(48));
			PRFS_SALT.Put(INistObjectIdentifiers.IdHMacWithSha3_224, Integers.ValueOf(28));
			PRFS_SALT.Put(INistObjectIdentifiers.IdHMacWithSha3_256, Integers.ValueOf(32));
			PRFS_SALT.Put(INistObjectIdentifiers.IdHMacWithSha3_384, Integers.ValueOf(48));
			PRFS_SALT.Put(INistObjectIdentifiers.IdHMacWithSha3_512, Integers.ValueOf(64));
			PRFS_SALT.Put(ICryptoProObjectIdentifiers.GostR3411Hmac, Integers.ValueOf(32));
			PRFS_SALT.Put(IRosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_256, Integers.ValueOf(32));
			PRFS_SALT.Put(IRosstandartObjectIdentifiers.id_tc26_hmac_gost_3411_12_512, Integers.ValueOf(64));
			PRFS_SALT.Put(IGMObjectIdentifiers.hmac_sm3, Integers.ValueOf(32));
		}
	}
}
