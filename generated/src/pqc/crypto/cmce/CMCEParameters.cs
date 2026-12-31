namespace Org.BouncyCastle.Pqc.Crypto.Cmce;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;

/// <remarks>
/// Deprecated. the standardised Classic McEliece KEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see org.bouncycastle.crypto.params.CMCEParameters and org.bouncycastle.jcajce.spec.CMCEParameterSpec). This is the legacy NIST round 3 (non-pc, incl. mceliece348864) implementation, retained for backwards compatibility.
/// </remarks>
public partial class CmceParameters : IKemParameters {
	private static int[] poly3488 = new int[] { 3, 1, 0 };

	private static int[] poly4608 = new int[] { 10, 9, 6, 0 };

	private static int[] poly6688 = new int[] { 7, 2, 1, 0 };

	private static int[] poly6960 = new int[] { 8, 0 };

	private static int[] poly8192 = new int[] { 7, 2, 1, 0 };

	public static readonly CmceParameters mceliece348864r3 = new CmceParameters("mceliece348864", 12, 3488, 64, poly3488, false, 128);

	public static readonly CmceParameters mceliece348864fr3 = new CmceParameters("mceliece348864f", 12, 3488, 64, poly3488, true, 128);

	public static readonly CmceParameters mceliece460896r3 = new CmceParameters("mceliece460896", 13, 4608, 96, poly4608, false, 192);

	public static readonly CmceParameters mceliece460896fr3 = new CmceParameters("mceliece460896f", 13, 4608, 96, poly4608, true, 192);

	public static readonly CmceParameters mceliece6688128r3 = new CmceParameters("mceliece6688128", 13, 6688, 128, poly6688, false, 256);

	public static readonly CmceParameters mceliece6688128fr3 = new CmceParameters("mceliece6688128f", 13, 6688, 128, poly6688, true, 256);

	public static readonly CmceParameters mceliece6960119r3 = new CmceParameters("mceliece6960119", 13, 6960, 119, poly6960, false, 256);

	public static readonly CmceParameters mceliece6960119fr3 = new CmceParameters("mceliece6960119f", 13, 6960, 119, poly6960, true, 256);

	public static readonly CmceParameters mceliece8192128r3 = new CmceParameters("mceliece8192128", 13, 8192, 128, poly8192, false, 256);

	public static readonly CmceParameters mceliece8192128fr3 = new CmceParameters("mceliece8192128f", 13, 8192, 128, poly8192, true, 256);

	private readonly string name;

	private readonly int m;

	private readonly int n;

	private readonly int t;

	private readonly bool usePivots;

	private readonly int defaultKeySize;

	private readonly CmceEngine engine;

	private CmceParameters(string name, int m, int n, int t, int[] p, bool usePivots, int defaultKeySize) {
		this.name = name;
		this.m = m;
		this.n = n;
		this.t = t;
		this.usePivots = usePivots;
		this.defaultKeySize = defaultKeySize;
		this.engine = new CmceEngine(m, n, t, p, usePivots, defaultKeySize);
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int M {
		get {
			return m;
		}
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int T {
		get {
			return t;
		}
	}

	public virtual int Mu {
		get {
			return (usePivots) ? 32 : 0;
		}
	}

	public virtual int Nu {
		get {
			return (usePivots) ? 64 : 0;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize;
		}
	}

	internal virtual CmceEngine GetEngine() {
		return engine;
	}
}
