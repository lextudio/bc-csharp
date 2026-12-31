namespace Org.BouncyCastle.Pqc.Crypto.Falcon;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class FalconPrivateKeyParameters : FalconKeyParameters {
	private readonly byte[] pk;

	private readonly byte[] f;

	private readonly byte[] g;

	private readonly byte[] F;

	// computed on first use, as it may need the public key derived; 0 means not yet computed
	private int hashCode;

	public FalconPrivateKeyParameters(FalconParameters parameters, byte[] f, byte[] g, byte[] F, byte[] pk_encoded) : base(true, parameters) {
		this.f = Arrays.Clone(f);
		this.g = Arrays.Clone(g);
		this.F = Arrays.Clone(F);
		this.pk = Arrays.Clone(pk_encoded);
	}

	/// <summary>
	/// Compare this key with another, in constant time over f, g and F. Whether the encoded public key was retained
	/// is not compared.
	/// </summary>
	/// <param name="o">the other object.</param>
	/// <returns>
	/// true if o is a Falcon private key with the same parameter set and private polynomials, false otherwise.
	/// </returns>
	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is FalconPrivateKeyParameters) {
			FalconPrivateKeyParameters other = (FalconPrivateKeyParameters)o;
			if (Parameters != other.Parameters) {
				return false;
			}
			// non-short-circuit & so the time taken does not depend on which component differs
			return Arrays.ConstantTimeAreEqual(f, other.f) & Arrays.ConstantTimeAreEqual(g, other.g) & Arrays.ConstantTimeAreEqual(F, other.F);
		}
		return false;
	}

	/// <summary>Return a hash code matching the hash code of the corresponding public key.</summary>
	public override int GetHashCode() {
		int hc = hashCode;
		if (hc == 0) {
			byte[] h;
			try {
				h = (pk == null || pk.Length == 0) ? DerivePublicKey() : pk;
			}
			catch (System.InvalidOperationException e) {
				// not a usable key: no public key to hash, but equal keys still fail the same way
				h = new byte[0];
			}
			hc = FalconPublicKeyParameters.HashCode(Parameters, h);
			hashCode = hc;
		}
		return hc;
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Concatenate(f, g, F);
		}
	}

	/// <summary>Return the encoded public key for this private key.</summary>
	/// <remarks>
	/// When this instance still carries the encoded public key (the usual case
	/// for a freshly generated key) that encoding is returned directly. When it
	/// does not — e.g. the key was reconstructed from only its private encoding
	/// (f &#8214; g &#8214; F), with no public key bytes retained — the public
	/// key h is recomputed from the private polynomials (h = g * f-1
	/// mod (q, xn+1)) (github #2297).
	/// </remarks>
	public virtual byte[] PublicKey {
		get {
			return (pk == null || pk.Length == 0) ? DerivePublicKey() : Arrays.Clone(pk);
		}
	}

	/// <summary>
	/// Return the matching <see cref="FalconPublicKeyParameters"/> for this private
	/// key, mirroring <c>MLDSAPrivateKeyParameters.getPublicKeyParameters()</c>.
	/// Lets wallet / HSM code recover the public key from a stored private key
	/// without re-running keygen; see <see cref="FalconPrivateKeyParameters.PublicKey"/> for how the key is
	/// recovered when no public key bytes were retained (github #2297).
	/// </summary>
	public virtual FalconPublicKeyParameters PublicKeyParameters {
		get {
			return new FalconPublicKeyParameters(Parameters, PublicKey);
		}
	}

	/// <summary>
	/// Recompute the encoded public key (h = g * f^-1 mod (q, x^n+1)) from the
	/// private polynomials, for the case where no encoded public key was
	/// retained. The returned bytes match <see cref="FalconPrivateKeyParameters.PublicKey"/> of a freshly
	/// generated key.
	/// </summary>
	/// <remarks>
	/// Throws <c>IllegalStateException</c> if the private polynomials cannot be decoded
	///                               or f is not invertible mod q.
	/// </remarks>
	private byte[] DerivePublicKey() {
		int logn = Parameters.LogN;
		int n = 1 << logn;
		int bits = (sbyte)FalconCodec.max_fg_bits[logn];
		byte[] fc = new byte[n];
		byte[] gc = new byte[n];
		if (FalconCodec.TrimI8Decode(fc, logn, bits, f, 0, f.Length) == 0) {
			throw new System.InvalidOperationException("unable to decode f");
		}
		if (FalconCodec.TrimI8Decode(gc, logn, bits, g, 0, g.Length) == 0) {
			throw new System.InvalidOperationException("unable to decode g");
		}
		short[] h = new short[n];
		short[] tmp = new short[n];
		if (FalconVrfy.ComputePublic(h, 0, fc, gc, logn, tmp, 0) == 0) {
			throw new System.InvalidOperationException("unable to recover public key: f not invertible mod q");
		}
		byte[] enc = new byte[1 + (14 * n / 8)];
		if (FalconCodec.ModQEncode(enc, enc.Length - 1, h, logn) != enc.Length - 1) {
			throw new System.InvalidOperationException("public key encoding failed");
		}
		return Arrays.CopyOfRange(enc, 1, enc.Length);
	}

	public virtual byte[] SpolyLittleF {
		get {
			return Arrays.Clone(f);
		}
	}

	public virtual byte[] G {
		get {
			return Arrays.Clone(g);
		}
	}

	public virtual byte[] SpolyBigF {
		get {
			return Arrays.Clone(F);
		}
	}
}
