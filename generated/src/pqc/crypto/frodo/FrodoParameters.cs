namespace Org.BouncyCastle.Pqc.Crypto.Frodo;

using Org.BouncyCastle.Sharpen;
using IKemParameters = Org.BouncyCastle.Pqc.Crypto.IKemParameters;
using IXof = Org.BouncyCastle.Crypto.IXof;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <remarks>
/// Deprecated. the standardised FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026) is now provided under org.bouncycastle.crypto and org.bouncycastle.jcajce (see FrodoKEMParameters / FrodoKEMParameterSpec). This is the legacy NIST round 3 (unsalted, eFrodoKEM) implementation, retained for backwards compatibility.
/// </remarks>
public partial class FrodoParameters : IKemParameters {
	private static readonly short[] cdf_table640 = new short[] { 4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767 };

	private static readonly short[] cdf_table976 = new short[] { 5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767 };

	private static readonly short[] cdf_table1344 = new short[] { 9142, 23462, 30338, 32361, 32725, 32765, 32767 };

	public static readonly FrodoParameters frodokem640aes = new FrodoParameters("frodokem640aes", 640, 15, 2, cdf_table640, new ShakeDigest(128), new FrodoMatrixGenerator.Aes128MatrixGenerator(640, (1 << 15)));

	public static readonly FrodoParameters frodokem640shake = new FrodoParameters("frodokem640shake", 640, 15, 2, cdf_table640, new ShakeDigest(128), new FrodoMatrixGenerator.Shake128MatrixGenerator(640, (1 << 15)));

	public static readonly FrodoParameters frodokem976aes = new FrodoParameters("frodokem976aes", 976, 16, 3, cdf_table976, new ShakeDigest(256), new FrodoMatrixGenerator.Aes128MatrixGenerator(976, (1 << 16)));

	public static readonly FrodoParameters frodokem976shake = new FrodoParameters("frodokem976shake", 976, 16, 3, cdf_table976, new ShakeDigest(256), new FrodoMatrixGenerator.Shake128MatrixGenerator(976, (1 << 16)));

	public static readonly FrodoParameters frodokem1344aes = new FrodoParameters("frodokem1344aes", 1344, 16, 4, cdf_table1344, new ShakeDigest(256), new FrodoMatrixGenerator.Aes128MatrixGenerator(1344, (1 << 16)));

	public static readonly FrodoParameters frodokem1344shake = new FrodoParameters("frodokem1344shake", 1344, 16, 4, cdf_table1344, new ShakeDigest(256), new FrodoMatrixGenerator.Shake128MatrixGenerator(1344, (1 << 16)));

	private readonly string name;

	private readonly int n;

	private readonly int D_;

	private readonly int B_;

	private readonly int defaultKeySize;

	private readonly FrodoEngine engine;

	private FrodoParameters(string name, int n, int D, int B, short[] cdf_table, IXof digest, FrodoMatrixGenerator mGen) {
		this.name = name;
		this.n = n;
		this.D_ = D;
		this.B_ = B;
		this.defaultKeySize = B * FrodoEngine.nbar * FrodoEngine.nbar;
		this.engine = new FrodoEngine(n, D, B, cdf_table, digest, mGen);
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual int SessionKeySize {
		get {
			return defaultKeySize;
		}
	}

	public virtual FrodoEngine Engine {
		get {
			return engine;
		}
	}

	public virtual int N {
		get {
			return n;
		}
	}

	public virtual int D {
		get {
			return D_;
		}
	}

	public virtual int B {
		get {
			return B_;
		}
	}
}
