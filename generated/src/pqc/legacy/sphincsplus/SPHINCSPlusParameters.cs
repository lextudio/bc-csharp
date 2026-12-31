namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus;

using Org.BouncyCastle.Sharpen;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

public partial class SphincsPlusParameters {
	// SHA-2
	public static readonly SphincsPlusParameters sha2_128f_robust;

	public static readonly SphincsPlusParameters sha2_128s_robust;

	public static readonly SphincsPlusParameters sha2_192f_robust;

	public static readonly SphincsPlusParameters sha2_192s_robust;

	public static readonly SphincsPlusParameters sha2_256f_robust;

	public static readonly SphincsPlusParameters sha2_256s_robust;

	public static readonly SphincsPlusParameters sha2_128f;

	public static readonly SphincsPlusParameters sha2_128s;

	public static readonly SphincsPlusParameters sha2_192f;

	public static readonly SphincsPlusParameters sha2_192s;

	public static readonly SphincsPlusParameters sha2_256f;

	public static readonly SphincsPlusParameters sha2_256s;

	// SHAKE-256.
	public static readonly SphincsPlusParameters shake_128f_robust;

	public static readonly SphincsPlusParameters shake_128s_robust;

	public static readonly SphincsPlusParameters shake_192f_robust;

	public static readonly SphincsPlusParameters shake_192s_robust;

	public static readonly SphincsPlusParameters shake_256f_robust;

	public static readonly SphincsPlusParameters shake_256s_robust;

	public static readonly SphincsPlusParameters shake_128f;

	public static readonly SphincsPlusParameters shake_128s;

	public static readonly SphincsPlusParameters shake_192f;

	public static readonly SphincsPlusParameters shake_192s;

	public static readonly SphincsPlusParameters shake_256f;

	public static readonly SphincsPlusParameters shake_256s;

	// Haraka.
	/// <remarks>Deprecated. obsolete to be removed</remarks>
	public static readonly SphincsPlusParameters haraka_128f;

	public static readonly SphincsPlusParameters haraka_128s;

	public static readonly SphincsPlusParameters haraka_192f;

	public static readonly SphincsPlusParameters haraka_192s;

	public static readonly SphincsPlusParameters haraka_256f;

	public static readonly SphincsPlusParameters haraka_256s;

	public static readonly SphincsPlusParameters haraka_128f_simple;

	public static readonly SphincsPlusParameters haraka_128s_simple;

	public static readonly SphincsPlusParameters haraka_192f_simple;

	public static readonly SphincsPlusParameters haraka_192s_simple;

	public static readonly SphincsPlusParameters haraka_256f_simple;

	public static readonly SphincsPlusParameters haraka_256s_simple;

	private static readonly Map<int?, SphincsPlusParameters> ID_TO_PARAMS;

	private readonly int? id;

	private readonly string name;

	private readonly ISphincsPlusEngineProvider engineProvider;

	private SphincsPlusParameters(int? id, string name, ISphincsPlusEngineProvider engineProvider) {
		this.id = id;
		this.name = name;
		this.engineProvider = engineProvider;
	}

	public virtual int? ID {
		get {
			return id;
		}
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	internal virtual int GetN() {
		return engineProvider.N;
	}

	internal virtual SphincsPlusEngine GetEngine() {
		return engineProvider.Get();
	}

	/// <summary>Return the SPHINCS+ parameters that map to the passed in parameter ID.</summary>
	/// <param name="id">the oid of interest.</param>
	/// <returns>the parameter set.</returns>
	public static SphincsPlusParameters GetParams(int? id) {
		return (SphincsPlusParameters)ID_TO_PARAMS.Get(id);
	}

	/// <summary>Return the OID that maps to the passed in SPHINCS+ parameters.</summary>
	/// <param name="params">the parameters of interest.</param>
	/// <returns>the OID for the parameter set.</returns>
	/// <remarks>Deprecated. Use <see cref="SphincsPlusParameters.ID"/> instead</remarks>
	public static int? GetID(SphincsPlusParameters @params) {
		return @params.ID;
	}

	public virtual byte[] Encoded {
		get {
			return Pack.IntToBigEndian(ID.IntValue());
		}
	}

	internal partial class Sha2EngineProvider : ISphincsPlusEngineProvider {
		internal readonly bool robust;

		internal readonly int n;

		internal readonly int w;

		internal readonly int d;

		internal readonly int a;

		internal readonly int k;

		internal readonly int h;

		internal Sha2EngineProvider(bool robust, int n, int w, int d, int a, int k, int h) {
			this.robust = robust;
			this.n = n;
			this.w = w;
			this.d = d;
			this.a = a;
			this.k = k;
			this.h = h;
		}

		public virtual int N {
			get {
				return n;
			}
		}

		public virtual SphincsPlusEngine Get() {
			return new SphincsPlusEngine.Sha2Engine(robust, n, unchecked((uint)(w)), unchecked((uint)(d)), a, k, unchecked((uint)(h)));
		}
	}

	internal partial class Shake256EngineProvider : ISphincsPlusEngineProvider {
		internal readonly bool robust;

		internal readonly int n;

		internal readonly int w;

		internal readonly int d;

		internal readonly int a;

		internal readonly int k;

		internal readonly int h;

		internal Shake256EngineProvider(bool robust, int n, int w, int d, int a, int k, int h) {
			this.robust = robust;
			this.n = n;
			this.w = w;
			this.d = d;
			this.a = a;
			this.k = k;
			this.h = h;
		}

		public virtual int N {
			get {
				return n;
			}
		}

		public virtual SphincsPlusEngine Get() {
			return new SphincsPlusEngine.Shake256Engine(robust, n, unchecked((uint)(w)), unchecked((uint)(d)), a, k, unchecked((uint)(h)));
		}
	}

	internal partial class HarakaSEngineProvider : ISphincsPlusEngineProvider {
		internal readonly bool robust;

		internal readonly int n;

		internal readonly int w;

		internal readonly int d;

		internal readonly int a;

		internal readonly int k;

		internal readonly int h;

		internal HarakaSEngineProvider(bool robust, int n, int w, int d, int a, int k, int h) {
			this.robust = robust;
			this.n = n;
			this.w = w;
			this.d = d;
			this.a = a;
			this.k = k;
			this.h = h;
		}

		public virtual int N {
			get {
				return n;
			}
		}

		public virtual SphincsPlusEngine Get() {
			return new SphincsPlusEngine.HarakaSEngine(robust, n, unchecked((uint)(w)), unchecked((uint)(d)), a, k, unchecked((uint)(h)));
		}
	}

	static SphincsPlusParameters() {
		sha2_128f_robust = new SphincsPlusParameters(Integers.ValueOf(0x010101), "sha2-128f-robust", new SphincsPlusParameters.Sha2EngineProvider(true, 16, 16, 22, 6, 33, 66));
		sha2_128s_robust = new SphincsPlusParameters(Integers.ValueOf(0x010102), "sha2-128s-robust", new SphincsPlusParameters.Sha2EngineProvider(true, 16, 16, 7, 12, 14, 63));
		sha2_192f_robust = new SphincsPlusParameters(Integers.ValueOf(0x010103), "sha2-192f-robust", new SphincsPlusParameters.Sha2EngineProvider(true, 24, 16, 22, 8, 33, 66));
		sha2_192s_robust = new SphincsPlusParameters(Integers.ValueOf(0x010104), "sha2-192s-robust", new SphincsPlusParameters.Sha2EngineProvider(true, 24, 16, 7, 14, 17, 63));
		sha2_256f_robust = new SphincsPlusParameters(Integers.ValueOf(0x010105), "sha2-256f-robust", new SphincsPlusParameters.Sha2EngineProvider(true, 32, 16, 17, 9, 35, 68));
		sha2_256s_robust = new SphincsPlusParameters(Integers.ValueOf(0x010106), "sha2-256s-robust", new SphincsPlusParameters.Sha2EngineProvider(true, 32, 16, 8, 14, 22, 64));
		sha2_128f = new SphincsPlusParameters(Integers.ValueOf(0x010201), "sha2-128f", new SphincsPlusParameters.Sha2EngineProvider(false, 16, 16, 22, 6, 33, 66));
		sha2_128s = new SphincsPlusParameters(Integers.ValueOf(0x010202), "sha2-128s", new SphincsPlusParameters.Sha2EngineProvider(false, 16, 16, 7, 12, 14, 63));
		sha2_192f = new SphincsPlusParameters(Integers.ValueOf(0x010203), "sha2-192f", new SphincsPlusParameters.Sha2EngineProvider(false, 24, 16, 22, 8, 33, 66));
		sha2_192s = new SphincsPlusParameters(Integers.ValueOf(0x010204), "sha2-192s", new SphincsPlusParameters.Sha2EngineProvider(false, 24, 16, 7, 14, 17, 63));
		sha2_256f = new SphincsPlusParameters(Integers.ValueOf(0x010205), "sha2-256f", new SphincsPlusParameters.Sha2EngineProvider(false, 32, 16, 17, 9, 35, 68));
		sha2_256s = new SphincsPlusParameters(Integers.ValueOf(0x010206), "sha2-256s", new SphincsPlusParameters.Sha2EngineProvider(false, 32, 16, 8, 14, 22, 64));
		shake_128f_robust = new SphincsPlusParameters(Integers.ValueOf(0x020101), "shake-128f-robust", new SphincsPlusParameters.Shake256EngineProvider(true, 16, 16, 22, 6, 33, 66));
		shake_128s_robust = new SphincsPlusParameters(Integers.ValueOf(0x020102), "shake-128s-robust", new SphincsPlusParameters.Shake256EngineProvider(true, 16, 16, 7, 12, 14, 63));
		shake_192f_robust = new SphincsPlusParameters(Integers.ValueOf(0x020103), "shake-192f-robust", new SphincsPlusParameters.Shake256EngineProvider(true, 24, 16, 22, 8, 33, 66));
		shake_192s_robust = new SphincsPlusParameters(Integers.ValueOf(0x020104), "shake-192s-robust", new SphincsPlusParameters.Shake256EngineProvider(true, 24, 16, 7, 14, 17, 63));
		shake_256f_robust = new SphincsPlusParameters(Integers.ValueOf(0x020105), "shake-256f-robust", new SphincsPlusParameters.Shake256EngineProvider(true, 32, 16, 17, 9, 35, 68));
		shake_256s_robust = new SphincsPlusParameters(Integers.ValueOf(0x020106), "shake-256s-robust", new SphincsPlusParameters.Shake256EngineProvider(true, 32, 16, 8, 14, 22, 64));
		shake_128f = new SphincsPlusParameters(Integers.ValueOf(0x020201), "shake-128f", new SphincsPlusParameters.Shake256EngineProvider(false, 16, 16, 22, 6, 33, 66));
		shake_128s = new SphincsPlusParameters(Integers.ValueOf(0x020202), "shake-128s", new SphincsPlusParameters.Shake256EngineProvider(false, 16, 16, 7, 12, 14, 63));
		shake_192f = new SphincsPlusParameters(Integers.ValueOf(0x020203), "shake-192f", new SphincsPlusParameters.Shake256EngineProvider(false, 24, 16, 22, 8, 33, 66));
		shake_192s = new SphincsPlusParameters(Integers.ValueOf(0x020204), "shake-192s", new SphincsPlusParameters.Shake256EngineProvider(false, 24, 16, 7, 14, 17, 63));
		shake_256f = new SphincsPlusParameters(Integers.ValueOf(0x020205), "shake-256f", new SphincsPlusParameters.Shake256EngineProvider(false, 32, 16, 17, 9, 35, 68));
		shake_256s = new SphincsPlusParameters(Integers.ValueOf(0x020206), "shake-256s", new SphincsPlusParameters.Shake256EngineProvider(false, 32, 16, 8, 14, 22, 64));
		haraka_128f = new SphincsPlusParameters(Integers.ValueOf(0x030101), "haraka-128f-robust", new SphincsPlusParameters.HarakaSEngineProvider(true, 16, 16, 22, 6, 33, 66));
		haraka_128s = new SphincsPlusParameters(Integers.ValueOf(0x030102), "haraka-128s-robust", new SphincsPlusParameters.HarakaSEngineProvider(true, 16, 16, 7, 12, 14, 63));
		haraka_192f = new SphincsPlusParameters(Integers.ValueOf(0x030103), "haraka-192f-robust", new SphincsPlusParameters.HarakaSEngineProvider(true, 24, 16, 22, 8, 33, 66));
		haraka_192s = new SphincsPlusParameters(Integers.ValueOf(0x030104), "haraka-192s-robust", new SphincsPlusParameters.HarakaSEngineProvider(true, 24, 16, 7, 14, 17, 63));
		haraka_256f = new SphincsPlusParameters(Integers.ValueOf(0x030105), "haraka-256f-robust", new SphincsPlusParameters.HarakaSEngineProvider(true, 32, 16, 17, 9, 35, 68));
		haraka_256s = new SphincsPlusParameters(Integers.ValueOf(0x030106), "haraka-256s-robust", new SphincsPlusParameters.HarakaSEngineProvider(true, 32, 16, 8, 14, 22, 64));
		haraka_128f_simple = new SphincsPlusParameters(Integers.ValueOf(0x030201), "haraka-128f-simple", new SphincsPlusParameters.HarakaSEngineProvider(false, 16, 16, 22, 6, 33, 66));
		haraka_128s_simple = new SphincsPlusParameters(Integers.ValueOf(0x030202), "haraka-128s-simple", new SphincsPlusParameters.HarakaSEngineProvider(false, 16, 16, 7, 12, 14, 63));
		haraka_192f_simple = new SphincsPlusParameters(Integers.ValueOf(0x030203), "haraka-192f-simple", new SphincsPlusParameters.HarakaSEngineProvider(false, 24, 16, 22, 8, 33, 66));
		haraka_192s_simple = new SphincsPlusParameters(Integers.ValueOf(0x030204), "haraka-192s-simple", new SphincsPlusParameters.HarakaSEngineProvider(false, 24, 16, 7, 14, 17, 63));
		haraka_256f_simple = new SphincsPlusParameters(Integers.ValueOf(0x030205), "haraka-256f-simple", new SphincsPlusParameters.HarakaSEngineProvider(false, 32, 16, 17, 9, 35, 68));
		haraka_256s_simple = new SphincsPlusParameters(Integers.ValueOf(0x030206), "haraka-256s-simple", new SphincsPlusParameters.HarakaSEngineProvider(false, 32, 16, 8, 14, 22, 64));
		ID_TO_PARAMS = new HashMap<int?, SphincsPlusParameters>();
		{
			SphincsPlusParameters[] all = new SphincsPlusParameters[] { sha2_128f_robust, sha2_128s_robust, sha2_192f_robust, sha2_192s_robust, sha2_256f_robust, sha2_256s_robust, sha2_128f, sha2_128s, sha2_192f, sha2_192s, sha2_256f, sha2_256s, shake_128f_robust, shake_128s_robust, shake_192f_robust, shake_192s_robust, shake_256f_robust, shake_256s_robust, shake_128f, shake_128s, shake_192f, shake_192s, shake_256f, shake_256s, haraka_128f, haraka_128s, haraka_192f, haraka_192s, haraka_256f, haraka_256s, haraka_128f_simple, haraka_128s_simple, haraka_192f_simple, haraka_192s_simple, haraka_256f_simple, haraka_256s_simple };
			for (int i = 0; i < all.Length; ++i) {
				SphincsPlusParameters parameters = all[i];
				ID_TO_PARAMS.Put(parameters.ID, parameters);
			}
		}
	}
}
