namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using SlhDsaEngine = Org.BouncyCastle.Crypto.Signers.SlhDsa.SlhDsaEngine;

public partial class SlhDsaParameters : IPqcParameters {
	internal partial interface ISlhDsaEngineProvider {
		int GetN();

		SlhDsaEngine Get();
	}

	public const int TYPE_PURE = 0;

	public const int TypeSha2_256 = 1;

	public const int TYPE_SHA2_512 = 2;

	public const int TypeShake128 = 3;

	public const int TypeShake256 = 4;

	// "Pure" SLH-DSA Parameters
	// SHA-2
	public static readonly SlhDsaParameters slh_dsa_sha2_128f = new SlhDsaParameters("SLH-DSA-SHA2-128F", new SlhDsaParameters.Sha2EngineProvider(16, 16, 22, 6, 33, 66), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_sha2_128s = new SlhDsaParameters("SLH-DSA-SHA2-128S", new SlhDsaParameters.Sha2EngineProvider(16, 16, 7, 12, 14, 63), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_sha2_192f = new SlhDsaParameters("SLH-DSA-SHA2-192F", new SlhDsaParameters.Sha2EngineProvider(24, 16, 22, 8, 33, 66), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_sha2_192s = new SlhDsaParameters("SLH-DSA-SHA2-192S", new SlhDsaParameters.Sha2EngineProvider(24, 16, 7, 14, 17, 63), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_sha2_256f = new SlhDsaParameters("SLH-DSA-SHA2-256F", new SlhDsaParameters.Sha2EngineProvider(32, 16, 17, 9, 35, 68), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_sha2_256s = new SlhDsaParameters("SLH-DSA-SHA2-256S", new SlhDsaParameters.Sha2EngineProvider(32, 16, 8, 14, 22, 64), TYPE_PURE);

	// SHAKE-256.
	public static readonly SlhDsaParameters slh_dsa_shake_128f = new SlhDsaParameters("SLH-DSA-SHAKE-128F", new SlhDsaParameters.Shake256EngineProvider(16, 16, 22, 6, 33, 66), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_shake_128s = new SlhDsaParameters("SLH-DSA-SHAKE-128S", new SlhDsaParameters.Shake256EngineProvider(16, 16, 7, 12, 14, 63), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_shake_192f = new SlhDsaParameters("SLH-DSA-SHAKE-192F", new SlhDsaParameters.Shake256EngineProvider(24, 16, 22, 8, 33, 66), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_shake_192s = new SlhDsaParameters("SLH-DSA-SHAKE-192S", new SlhDsaParameters.Shake256EngineProvider(24, 16, 7, 14, 17, 63), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_shake_256f = new SlhDsaParameters("SLH-DSA-SHAKE-256F", new SlhDsaParameters.Shake256EngineProvider(32, 16, 17, 9, 35, 68), TYPE_PURE);

	public static readonly SlhDsaParameters slh_dsa_shake_256s = new SlhDsaParameters("SLH-DSA-SHAKE-256S", new SlhDsaParameters.Shake256EngineProvider(32, 16, 8, 14, 22, 64), TYPE_PURE);

	// "Pre-hash" SLH-DSA Parameters
	// SHA-2
	public static readonly SlhDsaParameters slh_dsa_sha2_128f_with_sha256 = new SlhDsaParameters("SLH-DSA-SHA2-128F-WITH-SHA256", new SlhDsaParameters.Sha2EngineProvider(16, 16, 22, 6, 33, 66), TypeSha2_256);

	public static readonly SlhDsaParameters slh_dsa_sha2_128s_with_sha256 = new SlhDsaParameters("SLH-DSA-SHA2-128S-WITH-SHA256", new SlhDsaParameters.Sha2EngineProvider(16, 16, 7, 12, 14, 63), TypeSha2_256);

	public static readonly SlhDsaParameters slh_dsa_sha2_192f_with_sha512 = new SlhDsaParameters("SLH-DSA-SHA2-192F-WITH-SHA512", new SlhDsaParameters.Sha2EngineProvider(24, 16, 22, 8, 33, 66), TYPE_SHA2_512);

	public static readonly SlhDsaParameters slh_dsa_sha2_192s_with_sha512 = new SlhDsaParameters("SLH-DSA-SHA2-192S-WITH-SHA512", new SlhDsaParameters.Sha2EngineProvider(24, 16, 7, 14, 17, 63), TYPE_SHA2_512);

	public static readonly SlhDsaParameters slh_dsa_sha2_256f_with_sha512 = new SlhDsaParameters("SLH-DSA-SHA2-256F-WITH-SHA512", new SlhDsaParameters.Sha2EngineProvider(32, 16, 17, 9, 35, 68), TYPE_SHA2_512);

	public static readonly SlhDsaParameters slh_dsa_sha2_256s_with_sha512 = new SlhDsaParameters("SLH-DSA-SHA2-256S-WITH-SHA512", new SlhDsaParameters.Sha2EngineProvider(32, 16, 8, 14, 22, 64), TYPE_SHA2_512);

	// SHAKE-256.
	public static readonly SlhDsaParameters slh_dsa_shake_128f_with_shake128 = new SlhDsaParameters("SLH-DSA-SHAKE-128F-WITH-SHAKE128", new SlhDsaParameters.Shake256EngineProvider(16, 16, 22, 6, 33, 66), TypeShake128);

	public static readonly SlhDsaParameters slh_dsa_shake_128s_with_shake128 = new SlhDsaParameters("SLH-DSA-SHAKE-128S-WITH-SHAKE128", new SlhDsaParameters.Shake256EngineProvider(16, 16, 7, 12, 14, 63), TypeShake128);

	public static readonly SlhDsaParameters slh_dsa_shake_192f_with_shake256 = new SlhDsaParameters("SLH-DSA-SHAKE-192F-WITH-SHAKE256", new SlhDsaParameters.Shake256EngineProvider(24, 16, 22, 8, 33, 66), TypeShake256);

	public static readonly SlhDsaParameters slh_dsa_shake_192s_with_shake256 = new SlhDsaParameters("SLH-DSA-SHAKE-192S-WITH-SHAKE256", new SlhDsaParameters.Shake256EngineProvider(24, 16, 7, 14, 17, 63), TypeShake256);

	public static readonly SlhDsaParameters slh_dsa_shake_256f_with_shake256 = new SlhDsaParameters("SLH-DSA-SHAKE-256F-WITH-SHAKE256", new SlhDsaParameters.Shake256EngineProvider(32, 16, 17, 9, 35, 68), TypeShake256);

	public static readonly SlhDsaParameters slh_dsa_shake_256s_with_shake256 = new SlhDsaParameters("SLH-DSA-SHAKE-256S-WITH-SHAKE256", new SlhDsaParameters.Shake256EngineProvider(32, 16, 8, 14, 22, 64), TypeShake256);

	private readonly string name;

	private readonly SlhDsaParameters.ISlhDsaEngineProvider engineProvider;

	private readonly int preHashDigest;

	private SlhDsaParameters(string name, SlhDsaParameters.ISlhDsaEngineProvider engineProvider, int preHashDigest) {
		this.name = name;
		this.engineProvider = engineProvider;
		this.preHashDigest = preHashDigest;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int GetType() {
		return preHashDigest;
	}

	/// <summary>
	/// Return the NIST security category of this parameter set: 1 for the 128-bit sets, 3 for
	/// the 192-bit sets and 5 for the 256-bit sets (NIST IR 8547, Table 3).
	/// </summary>
	public virtual int SecurityCategory {
		get {
			switch (N) {
			case 16:
				return 1;
			case 24:
				return 3;
			default:
				return 5;
			}
		}
	}

	/// <summary>
	/// Return the classical security strength of this parameter set: 8 times its security
	/// parameter n, so 128, 192 or 256 bits (NIST IR 8547, Table 3).
	/// </summary>
	public virtual int ClassicalSecurityStrength {
		get {
			return 8 * N;
		}
	}

	public virtual int N {
		get {
			return engineProvider.GetN();
		}
	}

	public virtual SlhDsaEngine Engine {
		get {
			return engineProvider.Get();
		}
	}

	public virtual bool IsPreHash {
		get {
			return preHashDigest != TYPE_PURE;
		}
	}

	internal partial class Sha2EngineProvider : SlhDsaParameters.ISlhDsaEngineProvider {
		internal readonly int n;

		internal readonly int w;

		internal readonly int d;

		internal readonly int a;

		internal readonly int k;

		internal readonly int h;

		internal Sha2EngineProvider(int n, int w, int d, int a, int k, int h) {
			this.n = n;
			this.w = w;
			this.d = d;
			this.a = a;
			this.k = k;
			this.h = h;
		}

		public virtual int GetN() {
			return n;
		}

		public virtual SlhDsaEngine Get() {
			return new SlhDsaEngine.Sha2Engine(n, w, d, a, k, h);
		}
	}

	internal partial class Shake256EngineProvider : SlhDsaParameters.ISlhDsaEngineProvider {
		internal readonly int n;

		internal readonly int w;

		internal readonly int d;

		internal readonly int a;

		internal readonly int k;

		internal readonly int h;

		internal Shake256EngineProvider(int n, int w, int d, int a, int k, int h) {
			this.n = n;
			this.w = w;
			this.d = d;
			this.a = a;
			this.k = k;
			this.h = h;
		}

		public virtual int GetN() {
			return n;
		}

		public virtual SlhDsaEngine Get() {
			return new SlhDsaEngine.Shake256Engine(n, w, d, a, k, h);
		}
	}
}
