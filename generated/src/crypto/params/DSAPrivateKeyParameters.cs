namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial class DsaPrivateKeyParameters : DsaKeyParameters, Destroyable {
	private BigInteger x;

	private volatile bool destroyed;

	public DsaPrivateKeyParameters(BigInteger x, DsaParameters @params) : base(true, @params) {
		this.x = Validate(x, @params);
	}

	// x is multiplied and reduced modulo q when a signature is formed, in a constant-time form
	// that requires it already reduced, and FIPS 186-4 sec. 4.1 puts it in [1, q-1] in any case.
	// Unlike the ECCSI signing key, a DSA key carries the parameters that bound it, so the check
	// belongs here rather than at the point of use.
	private static BigInteger Validate(BigInteger x, DsaParameters @params) {
		if (x != null && @params != null && (x.Signum() <= 0 || x.CompareTo(@params.Q) >= 0)) {
			throw new System.ArgumentException("x must be in [1, q-1]");
		}
		return x;
	}

	public virtual BigInteger X {
		get {
			BigInteger value = x;
			// the null check catches a destroy() in progress whose flag write is not yet visible;
			// as BigInteger is immutable a non-null snapshot is always the intact pre-destroy value.
			if (destroyed || value == null) {
				throw new System.InvalidOperationException("key destroyed");
			}
			return value;
		}
	}

	/// <summary>Destroy this object, dropping its reference to the private value.</summary>
	/// <remarks>
	/// As <c>BigInteger</c> is immutable the private value cannot be zeroized in place;
	/// destruction drops the internal reference so the value becomes unreachable (cleared on
	/// garbage collection). The (public) domain parameters are retained. After destruction
	/// <see cref="DsaPrivateKeyParameters.X"/> throws <c>IllegalStateException</c>.
	/// </remarks>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				this.x = null;
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}
}
