namespace Org.BouncyCastle.Pqc.Crypto.Sdith;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;

/// <summary>
/// SDitH private key, in the same expanded form that the reference KAT files
/// write out (sdith_full_key_t).
/// </summary>
/// <remarks>
/// Layout:
/// <code>
///   H_a_seed (seedSize)  ||  y (m-k)  ||  s_A (k)  ||  q_poly (d * w/d)  ||  p_poly (d * w/d)
/// </code>
/// The <c>mSeed</c> is held alongside the expanded key whenever it is known
/// (after keygen); when reconstructed from a flat encoded blob we have only the
/// expanded data and <see cref="SDitHPrivateKeyParameters.Seed"/> returns <c>null</c>.
/// </remarks>
public partial class SDitHPrivateKeyParameters : AsymmetricKeyParameter {
	private readonly SDitHParameters parameters;

	private readonly byte[] mSeed;

	private readonly byte[] hASeed;

	private readonly byte[] y;

	private readonly byte[] sA;

	private readonly byte[] qPoly;

	private readonly byte[] pPoly;

	public SDitHPrivateKeyParameters(SDitHParameters parameters, byte[] mSeed, byte[] hASeed, byte[] y, byte[] sA, byte[] qPoly, byte[] pPoly) : base(true) {
		int k = parameters.K;
		int ySize = parameters.YSize;
		int qpSize = parameters.D * parameters.Wd;
		if (hASeed.Length != parameters.SeedSize || y.Length != ySize) {
			throw new System.ArgumentException("compressed pubkey component length mismatch");
		}
		if (sA.Length != k || qPoly.Length != qpSize || pPoly.Length != qpSize) {
			throw new System.ArgumentException("private payload length mismatch");
		}
		this.parameters = parameters;
		this.mSeed = Arrays.Clone(mSeed);
		this.hASeed = Arrays.Clone(hASeed);
		this.y = Arrays.Clone(y);
		this.sA = Arrays.Clone(sA);
		this.qPoly = Arrays.Clone(qPoly);
		this.pPoly = Arrays.Clone(pPoly);
	}

	public SDitHPrivateKeyParameters(SDitHParameters parameters, byte[] encoded) : base(true) {
		int seedSize = parameters.SeedSize;
		int ySize = parameters.YSize;
		int k = parameters.K;
		int d = parameters.D;
		int wd = parameters.Wd;
		int qpSize = d * wd;
		int expected = seedSize + ySize + k + qpSize + qpSize;
		if (encoded.Length != expected) {
			throw new System.ArgumentException("encoded length mismatch: expected " + expected + ", got " + encoded.Length);
		}
		int off = 0;
		this.parameters = parameters;
		this.mSeed = null;
		this.hASeed = Arrays.CopyOfRange(encoded, off, off + seedSize);
		off += seedSize;
		this.y = Arrays.CopyOfRange(encoded, off, off + ySize);
		off += ySize;
		this.sA = Arrays.CopyOfRange(encoded, off, off + k);
		off += k;
		// Hypercube reference packs all q chunks then all p chunks (matches the
		// C struct's row-major sdith_full_key_t layout).
		// Threshold reference packs (q[0] || p[0] || q[1] || p[1] || ...) per
		// chunk (matches serialize_instance_solution in witness.c).
		if (parameters.Variant == SDitHParameters.VariantThreshold) {
			this.qPoly = new byte[qpSize];
			this.pPoly = new byte[qpSize];
			for (int chunk = 0; chunk < d; ++chunk) {
				JavaSystem.Arraycopy(encoded, off, this.qPoly, chunk * wd, wd);
				off += wd;
				JavaSystem.Arraycopy(encoded, off, this.pPoly, chunk * wd, wd);
				off += wd;
			}
		}
		else {
			this.qPoly = Arrays.CopyOfRange(encoded, off, off + qpSize);
			off += qpSize;
			this.pPoly = Arrays.CopyOfRange(encoded, off, off + qpSize);
		}
	}

	public virtual SDitHParameters Parameters {
		get {
			return parameters;
		}
	}

	public virtual byte[] Encoded {
		get {
			if (parameters.Variant == SDitHParameters.VariantThreshold) {
				int d = parameters.D;
				int wd = parameters.Wd;
				byte[][] parts = new byte[3 + 2 * d][];
				parts[0] = hASeed;
				parts[1] = y;
				parts[2] = sA;
				int idx = 3;
				for (int chunk = 0; chunk < d; ++chunk) {
					parts[idx++] = Arrays.CopyOfRange(qPoly, chunk * wd, (chunk + 1) * wd);
					parts[idx++] = Arrays.CopyOfRange(pPoly, chunk * wd, (chunk + 1) * wd);
				}
				return Arrays.Concatenate(parts);
			}
			return Arrays.Concatenate(new byte[][] { hASeed, y, sA, qPoly, pPoly });
		}
	}

	public virtual byte[] Seed {
		get {
			return Arrays.Clone(mSeed);
		}
	}

	public virtual byte[] HASeed {
		get {
			return Arrays.Clone(hASeed);
		}
	}

	public virtual byte[] Y {
		get {
			return Arrays.Clone(y);
		}
	}

	public virtual byte[] SA {
		get {
			return Arrays.Clone(sA);
		}
	}

	public virtual byte[] QPoly {
		get {
			return Arrays.Clone(qPoly);
		}
	}

	public virtual byte[] PPoly {
		get {
			return Arrays.Clone(pPoly);
		}
	}

	public virtual SDitHPublicKeyParameters PublicKeyParameters {
		get {
			return new SDitHPublicKeyParameters(parameters, hASeed, y);
		}
	}
}
