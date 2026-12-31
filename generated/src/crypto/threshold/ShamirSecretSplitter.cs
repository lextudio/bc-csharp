namespace Org.BouncyCastle.Crypto.Threshold;

using Org.BouncyCastle.Sharpen;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class ShamirSecretSplitter : ISecretSplitter {
	public partial class Algorithm : Org.BouncyCastle.Sharpen.Enum {
		public static readonly Algorithm Aes = (Algorithm)new Algorithm().Init("AES", 0);

		public static readonly Algorithm Rsa = (Algorithm)new Algorithm().Init("RSA", 1);

		private static readonly Algorithm[] values_ = { Aes, Rsa };

		public static Algorithm[] Values() {
			return (Algorithm[])values_.Clone();
		}

		public static Algorithm ValueOf(string name) {
			return (Algorithm)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(Algorithm), name);
		}
	}

	/// <summary>The GF(256) arithmetic to use.</summary>
	/// <remarks>
	/// Deprecated. no longer selects anything. Mode.Table indexed log/exp tables with the secret being
	/// split and with the share bytes, so which cache line it touched revealed them; both values now
	/// use the same constant-time arithmetic. Use <see cref="ShamirSecretSplitter.GetInstance"/>,
	/// which takes no mode.
	/// </remarks>
	public partial class Mode : Org.BouncyCastle.Sharpen.Enum {
		public static readonly Mode Native = (Mode)new Mode().Init("Native", 0);

		public static readonly Mode Table = (Mode)new Mode().Init("Table", 1);

		private static readonly Mode[] values_ = { Native, Table };

		public static Mode[] Values() {
			return (Mode[])values_.Clone();
		}

		public static Mode ValueOf(string name) {
			return (Mode)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(Mode), name);
		}
	}

	private readonly Polynomial poly;

	/// <summary>Length of the secret</summary>
	protected int l;

	protected SecureRandom random;

	/// <summary>Create a splitter using constant-time GF(256) arithmetic.</summary>
	/// <param name="algorithm">the reduction polynomial to work over.</param>
	/// <param name="l">length in bytes of the secret to be split.</param>
	/// <param name="random">source of randomness for the polynomial coefficients.</param>
	public static ShamirSecretSplitter GetInstance(ShamirSecretSplitter.Algorithm algorithm, int l, SecureRandom random) {
		return new ShamirSecretSplitter(algorithm, l, random);
	}

	/// <remarks>
	/// Deprecated. the mode is ignored - see <see cref="ShamirSecretSplitter.Mode"/>. Use
	/// <see cref="ShamirSecretSplitter.GetInstance"/>.
	/// </remarks>
	public ShamirSecretSplitter(ShamirSecretSplitter.Algorithm algorithm, ShamirSecretSplitter.Mode mode, int l, SecureRandom random) : this(algorithm, l, random) {
	}

	private ShamirSecretSplitter(ShamirSecretSplitter.Algorithm algorithm, int l, SecureRandom random) {
		if (l < 0 || l > 65534) {
			throw new System.ArgumentException("Invalid input: l ranges from 0 to 65534 (2^16-2) bytes.");
		}
		poly = new Polynomial(algorithm);
		this.l = l;
		this.random = random;
	}

	public virtual ShamirSplitSecret Split(int m, int n) {
		byte[][] p = InitP(m, n);
		byte[][] sr = Arrays.New<byte>(m, l);
		ShamirSplitSecretShare[] secretShares = new ShamirSplitSecretShare[n];
		int i;
		for (i = 0; i < m; i++) {
			random.NextBytes(sr[i]);
		}
		for (i = 0; i < p.Length; i++) {
			secretShares[i] = CreateShare(p[i], sr, i + 1);
		}
		Clear(sr);
		return new ShamirSplitSecret(poly, secretShares);
	}

	public virtual ShamirSplitSecret SplitAround(ISecretShare s, int m, int n) {
		byte[][] p = InitP(m, n);
		byte[][] sr = Arrays.New<byte>(m, l);
		ShamirSplitSecretShare[] secretShares = new ShamirSplitSecretShare[n];
		byte[] ss0 = s.GetEncoded();
		if (ss0.Length != l) {
			throw new System.ArgumentException("Invalid input: the secret share must be l bytes long.");
		}
		secretShares[0] = new ShamirSplitSecretShare(ss0, 1);
		int i;
		int j;
		byte tmp;
		for (i = 0; i < m; i++) {
			random.NextBytes(sr[i]);
		}
		// the share at x = 1 is the XOR of every coefficient row, so sr[0] is chosen to make it come
		// out as the supplied share - with m == 1 there are no other rows and sr[0] is that share
		for (i = 0; i < l; i++) {
			tmp = ss0[i];
			for (j = 1; j < m; j++) {
				tmp ^= sr[j][i];
			}
			sr[0][i] = tmp;
		}
		for (i = 1; i < p.Length; i++) {
			secretShares[i] = CreateShare(p[i], sr, i + 1);
		}
		Clear(sr);
		// only where the encoding is known to be a copy: another SecretShare may hand out its own array
		if (s is ShamirSplitSecretShare) {
			global::Org.BouncyCastle.Utilities.Arrays.Clear(ss0);
		}
		return new ShamirSplitSecret(poly, secretShares);
	}

	public virtual ShamirSplitSecret Resplit(byte[] secret, int m, int n) {
		if (secret.Length != l) {
			throw new System.ArgumentException("Invalid input: the secret must be l bytes long.");
		}
		byte[][] p = InitP(m, n);
		byte[][] sr = Arrays.New<byte>(m, l);
		ShamirSplitSecretShare[] secretShares = new ShamirSplitSecretShare[n];
		sr[0] = global::Org.BouncyCastle.Utilities.Arrays.Clone(secret);
		int i;
		for (i = 1; i < m; i++) {
			random.NextBytes(sr[i]);
		}
		for (i = 0; i < p.Length; i++) {
			secretShares[i] = CreateShare(p[i], sr, i + 1);
		}
		Clear(sr);
		return new ShamirSplitSecret(poly, secretShares);
	}

	// a share holds its own copy, so the bytes it was made from are cleared once it has them
	private ShamirSplitSecretShare CreateShare(byte[] p, byte[][] sr, int r) {
		byte[] share = poly.GfVecMul(p, sr);
		ShamirSplitSecretShare secretShare = new ShamirSplitSecretShare(share, r);
		global::Org.BouncyCastle.Utilities.Arrays.Clear(share);
		return secretShare;
	}

	// the coefficient rows: the secret, or the share being split around, and the random rows that would recover it
	private static void Clear(byte[][] sr) {
		for (int i = 0; i != sr.Length; i++) {
			global::Org.BouncyCastle.Utilities.Arrays.Clear(sr[i]);
		}
	}

	private byte[][] InitP(int m, int n) {
		if (m < 1 || m > 255) {
			throw new System.ArgumentException("Invalid input: m must be less than 256 and positive.");
		}
		if (n < m || n > 255) {
			throw new System.ArgumentException("Invalid input: n must be less than 256 and greater than or equal to m.");
		}
		byte[][] p = Arrays.New<byte>(n, m);
		for (int i = 0; i < n; i++) {
			for (int j = 0; j < m; j++) {
				p[i][j] = poly.GfPow((sbyte)((byte)(i + 1)), (byte)j);
			}
		}
		return p;
	}

	ISplitSecret ISecretSplitter.Resplit(byte[] a0, int a1, int a2) {
		return Resplit(a0, a1, a2);
	}

	ISplitSecret ISecretSplitter.Split(int a0, int a1) {
		return Split(a0, a1);
	}

	ISplitSecret ISecretSplitter.SplitAround(ISecretShare a0, int a1, int a2) {
		return SplitAround(a0, a1, a2);
	}
}
