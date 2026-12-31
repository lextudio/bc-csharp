namespace Org.BouncyCastle.Pqc.Crypto.Mqom;

using Org.BouncyCastle.Sharpen;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// ExpandEquations (spec algorithm 2). For each i in [0, m-1] derives
/// a per-equation seed via XOF1, then runs the deterministic PRG with
/// salt = 0, execution index 0, to draw the n(n+1)/2 + n field elements
/// forming the i-th lower-triangular matrix A_i and bias vector b_i.
/// </summary>
/// <remarks>
/// Output: <c>aHat</c> contains the m matrices stored row-major,
/// lower-triangular, with row j of A_i taking n positions (last n-j-1 set
/// to zero). For K = GF(256) each element is one byte (aHat length is
/// m*n*n). For K = GF(256^2) each element is two bytes (length m*n*n*2).
/// </remarks>
internal sealed partial class MqomExpand {
	private readonly MqomParameters @params;

	private readonly MqomSymmetric sym;

	private readonly int n;

	private readonly int m;

	private readonly int extBytesPerElt;

	/* Scratch — sized at construction, reused across expand() calls. */
	private readonly byte[] scratchStream;

	// nbEq
	private readonly byte[] scratchSeedEq;

	// seedSize
	private readonly byte[] scratchPrgSalt;

	// saltSize (zero)
	private readonly byte[] scratchI16;

	// 2
	internal MqomExpand(MqomSymmetric sym) {
		this.@params = sym.GetParameters();
		this.sym = sym;
		this.n = @params.MqN;
		this.m = @params.MqM / @params.Mu;
		this.extBytesPerElt = @params.ExtFieldLog2 / 8;
		int nfEq = n + (n * (n + 1) / 2);
		this.scratchStream = new byte[nfEq * extBytesPerElt];
		this.scratchSeedEq = new byte[@params.SeedSize];
		this.scratchPrgSalt = new byte[@params.SaltSize];
		this.scratchI16 = new byte[2];
	}

	internal void Expand(byte[] mseedEq, byte[] aHat, byte[] bHat) {
		int nbEq = scratchStream.Length;
		byte[] stream = scratchStream;
		byte[] seedEq = scratchSeedEq;
		byte[] prgSalt = scratchPrgSalt;
		byte[] i16 = scratchI16;
		int rowStride = n * extBytesPerElt;
		for (int i = 0; i < m; i++) {
			i16[0] = (byte)(i & 0xFF);
			i16[1] = (byte)((i >>> 8) & 0xFF);
			ShakeDigest xof = sym.NewXof();
			sym.XofUpdateTag(xof, 1);
			xof.BlockUpdate(mseedEq, 0, 2 * @params.SeedSize);
			xof.BlockUpdate(i16, 0, 2);
			sym.XofSqueeze(xof, seedEq, 0, @params.SeedSize);
			sym.Prg(prgSalt, 0, seedEq, 0, nbEq, stream, 0);
			int k = 0;
			int matBase = i * n * rowStride;
			for (int j = 0; j < n; j++) {
				int rowLen = (j + 1) * extBytesPerElt;
				int rowOff = matBase + j * rowStride;
				JavaSystem.Arraycopy(stream, k, aHat, rowOff, rowLen);
				for (int t = rowLen; t < rowStride; t++) {
					aHat[rowOff + t] = 0;
				}
				k += rowLen;
			}
			int bBase = i * rowStride;
			JavaSystem.Arraycopy(stream, k, bHat, bBase, rowStride);
		}
	}
}
