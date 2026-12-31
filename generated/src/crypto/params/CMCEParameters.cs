namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using CmceEngine = Org.BouncyCastle.Crypto.Kems.Cmce.CmceEngine;
using IKemParameters = Org.BouncyCastle.Crypto.IKemParameters;

/// <summary>
/// Parameter sets for the Classic McEliece KEM as standardised in ISO/IEC 18033-2:2006/Amd 2:2026,
/// Clause 13.
/// </summary>
/// <remarks>
/// <para>
/// Four parameter sets are provided for each of the four standardised code sizes (460896, 6688128,
/// 6960119 and 8192128): a base set, a semi-systematic key-generation variant ("f"), a
/// plaintext-confirmation variant ("pc"), and a combined variant ("pcf"). All sixteen sets use
/// GF(2^13) and produce a 256-bit (32-byte) session key. The non-standardised mceliece348864 size is
/// not provided; the deprecated NIST round 3 implementation that carried it, formerly under
/// <c>org.bouncycastle.pqc.crypto.cmce</c>, has been removed.</para><para>Deprecated. Now believed unsafe to use - will be removed in a future release.</para>
/// </remarks>
public partial class CmceParameters : IKemParameters {
	private static readonly int[] poly4608 = new int[] { 10, 9, 6, 0 };

	private static readonly int[] poly6688 = new int[] { 7, 2, 1, 0 };

	private static readonly int[] poly6960 = new int[] { 8, 0 };

	private static readonly int[] poly8192 = new int[] { 7, 2, 1, 0 };

	public static readonly CmceParameters mceliece460896 = new CmceParameters("mceliece460896", 13, 4608, 96, poly4608, false, false, 256);

	public static readonly CmceParameters mceliece460896f = new CmceParameters("mceliece460896f", 13, 4608, 96, poly4608, true, false, 256);

	public static readonly CmceParameters mceliece460896pc = new CmceParameters("mceliece460896pc", 13, 4608, 96, poly4608, false, true, 256);

	public static readonly CmceParameters mceliece460896pcf = new CmceParameters("mceliece460896pcf", 13, 4608, 96, poly4608, true, true, 256);

	public static readonly CmceParameters mceliece6688128 = new CmceParameters("mceliece6688128", 13, 6688, 128, poly6688, false, false, 256);

	public static readonly CmceParameters mceliece6688128f = new CmceParameters("mceliece6688128f", 13, 6688, 128, poly6688, true, false, 256);

	public static readonly CmceParameters mceliece6688128pc = new CmceParameters("mceliece6688128pc", 13, 6688, 128, poly6688, false, true, 256);

	public static readonly CmceParameters mceliece6688128pcf = new CmceParameters("mceliece6688128pcf", 13, 6688, 128, poly6688, true, true, 256);

	public static readonly CmceParameters mceliece6960119 = new CmceParameters("mceliece6960119", 13, 6960, 119, poly6960, false, false, 256);

	public static readonly CmceParameters mceliece6960119f = new CmceParameters("mceliece6960119f", 13, 6960, 119, poly6960, true, false, 256);

	public static readonly CmceParameters mceliece6960119pc = new CmceParameters("mceliece6960119pc", 13, 6960, 119, poly6960, false, true, 256);

	public static readonly CmceParameters mceliece6960119pcf = new CmceParameters("mceliece6960119pcf", 13, 6960, 119, poly6960, true, true, 256);

	public static readonly CmceParameters mceliece8192128 = new CmceParameters("mceliece8192128", 13, 8192, 128, poly8192, false, false, 256);

	public static readonly CmceParameters mceliece8192128f = new CmceParameters("mceliece8192128f", 13, 8192, 128, poly8192, true, false, 256);

	public static readonly CmceParameters mceliece8192128pc = new CmceParameters("mceliece8192128pc", 13, 8192, 128, poly8192, false, true, 256);

	public static readonly CmceParameters mceliece8192128pcf = new CmceParameters("mceliece8192128pcf", 13, 8192, 128, poly8192, true, true, 256);

	private readonly string name;

	private readonly int m;

	private readonly int n;

	private readonly int t;

	private readonly int[] poly;

	private readonly bool usePivots;

	private readonly bool pc;

	private readonly int defaultKeySize;

	private CmceParameters(string name, int m, int n, int t, int[] poly, bool usePivots, bool pc, int defaultKeySize) {
		this.name = name;
		this.m = m;
		this.n = n;
		this.t = t;
		this.poly = poly;
		this.usePivots = usePivots;
		this.pc = pc;
		this.defaultKeySize = defaultKeySize;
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

	public virtual int[] Poly {
		get {
			return Arrays.Clone(poly);
		}
	}

	public virtual bool IsUsePivots {
		get {
			return usePivots;
		}
	}

	public virtual bool IsPc {
		get {
			return pc;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize;
		}
	}

	public virtual int EncapsulationLength {
		get {
			return CmceEngine.GetInstance(this).CipherTextSize;
		}
	}
}
